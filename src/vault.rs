//! HashiVault / OpenBao KV v2 client with AppRole, workload JWT, or token-file authentication.
//!
//! Stores address book entries (connection credentials) in Vault.
//! Path structure:
//!   <mount>/data/<base_path>/shared/<folder>/<entry>       — shared across instances
//!   <mount>/data/<base_path>/instance/<name>/<folder>/<entry> — instance-specific
//!
//! Each folder has a `.config` sentinel key containing `FolderConfig`
//! (allowed_groups, description) that controls OIDC group-based access.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::sync::RwLock;

use crate::config::VaultConfig;
use crate::tunnel;

// ── Error type ──

#[derive(Debug)]
pub enum VaultError {
    Auth(String),
    NotFound,
    Forbidden,
    Http(reqwest::Error),
    Parse(String),
    BadName(String),
    /// The backend serving this scope is configured but not currently
    /// connected (initial connect pending or the Vault is down). Distinct from
    /// a Vault that returns an error: the request never left rustguac.
    Unavailable,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auth(msg) => write!(f, "vault auth error: {}", msg),
            Self::NotFound => write!(f, "not found in vault"),
            Self::Forbidden => write!(f, "vault access denied"),
            Self::Http(e) => write!(f, "vault HTTP error: {}", e),
            Self::Parse(msg) => write!(f, "vault response parse error: {}", msg),
            Self::BadName(msg) => write!(f, "invalid name: {}", msg),
            Self::Unavailable => write!(f, "vault backend not available"),
        }
    }
}

impl From<reqwest::Error> for VaultError {
    fn from(e: reqwest::Error) -> Self {
        VaultError::Http(e)
    }
}

// ── Data types ──

/// Folder access configuration stored at `<folder>/.config` in Vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderConfig {
    pub allowed_groups: Vec<String>,
    /// Users granted access by login email, in addition to `allowed_groups`.
    /// Compared without regard to case. A user need not have logged in yet:
    /// access is decided from their identity at the time they ask. Omitted
    /// from the stored config when empty, so existing configs are unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_users: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// Human-readable title shown instead of the folder key (e.g. the NetBox
    /// tenant name over its sanitised key). Omitted from the stored config
    /// when empty, so existing configs are unchanged.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    /// When true, if the folder's own `allowed_groups` doesn't grant access,
    /// the access check walks up the parent path and tries each ancestor's
    /// config. New folders default to `true` in the UI; legacy configs
    /// deserialise as `false` so existing deployments keep their
    /// per-folder-only semantics until an admin opts in.
    #[serde(default)]
    pub inherit_from_parent: bool,
}

/// Who is asking for access to a folder: their login email (absent for API
/// keys, which are admins and never get here) and their OIDC groups.
#[derive(Debug, Clone, Copy)]
pub struct FolderSubject<'a> {
    pub email: Option<&'a str>,
    pub groups: &'a [String],
}

/// Credentials a folder lends to entries that have none of their own, keyed
/// by session type (`ssh`, `rdp`, `vnc`, `web`, ...). Stored at
/// `<folder>/.defaults` beside `.config`, so an entry created without secrets
/// (a NetBox webhook, a bulk import) is connectable the moment it exists,
/// with no second pass to fill it in. A subfolder without its own `.defaults`
/// inherits its nearest ancestor's, per type, as far up as
/// `inherit_from_parent` allows (see `resolve_effective_defaults`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DefaultCredentials {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Also lend these to entries that use credential variables, when the
    /// connecting user has set none of the entry's variables (#297). Off
    /// unless a folder turns it on, so an unset variable still prompts by
    /// default instead of connecting with a shared account.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cover_variables: bool,
}

impl DefaultCredentials {
    /// Whether these defaults carry something that can authenticate (a
    /// username alone does not).
    pub fn has_secret(&self) -> bool {
        self.password.as_deref().is_some_and(|p| !p.is_empty())
            || self.private_key.as_deref().is_some_and(|k| !k.is_empty())
    }
}

/// Per-session-type default credentials of one folder.
pub type FolderDefaults = std::collections::BTreeMap<String, DefaultCredentials>;

/// Whether the entry carries a password or private key of its own.
pub fn entry_has_own_credentials(e: &AddressBookEntry) -> bool {
    e.password.as_deref().is_some_and(|p| !p.is_empty())
        || e.private_key.as_deref().is_some_and(|k| !k.is_empty())
}

/// Whether an entry is a candidate for folder defaults: it has no password
/// or private key of its own and is not set to prompt at connect time (a
/// prompting entry keeps prompting, defaults or not) or to connect without
/// a password.
pub fn entry_takes_folder_defaults(e: &AddressBookEntry) -> bool {
    !entry_has_own_credentials(e)
        && e.prompt_credentials != Some(true)
        && !entry_connects_without_password(e)
}

/// Whether an RDP or VNC entry is set to connect with no password and no
/// prompt (#425): a shared kiosk or guest account, or a VNC server without
/// one. Prompting wins when both are set. Such an entry is never lent the
/// folder's default credentials.
pub fn entry_connects_without_password(e: &AddressBookEntry) -> bool {
    e.no_password == Some(true)
        && e.prompt_credentials != Some(true)
        && matches!(e.session_type.as_str(), "rdp" | "vnc")
}

/// Give an entry without credentials of its own the folder defaults for its
/// session type. The entry's own username and domain win when set; the
/// defaults' password and private key are taken as they are. Returns whether
/// anything was applied: false when the entry already has a secret or is set
/// to prompt, when the folder has no defaults for the type, or when those
/// defaults have no secret.
pub fn apply_folder_defaults(entry: &mut AddressBookEntry, defaults: &FolderDefaults) -> bool {
    if !entry_takes_folder_defaults(entry) {
        return false;
    }
    let Some(d) = defaults.get(&entry.session_type) else {
        return false;
    };
    if !d.has_secret() {
        return false;
    }
    if entry.username.as_deref().is_none_or(str::is_empty) && d.username.is_some() {
        entry.username = d.username.clone();
    }
    if entry.domain.as_deref().is_none_or(str::is_empty) && d.domain.is_some() {
        entry.domain = d.domain.clone();
    }
    entry.password = d.password.clone().filter(|p| !p.is_empty());
    entry.private_key = d.private_key.clone().filter(|k| !k.is_empty());
    true
}

/// The credential variables connecting to an entry needs from the user: its
/// own, and those of the folder defaults it borrows (a default password of
/// `$tenant_password`). Defaults are lent before variables are resolved, so a
/// variable set only in a folder's defaults is still the user's to fill in.
/// My Credentials lists these and the "credentials needed" marker checks them.
pub fn connect_credential_variables(
    e: &AddressBookEntry,
    defaults: Option<&FolderDefaults>,
) -> Vec<String> {
    match defaults {
        Some(d) if entry_takes_folder_defaults(e) => {
            let mut lent = e.clone();
            apply_folder_defaults(&mut lent, d);
            entry_credential_variables(&lent)
        }
        _ => entry_credential_variables(e),
    }
}

/// The entry `e` would be with folder defaults standing in for its credential
/// variables (#297), when they may: the defaults for its type have a secret
/// and `cover_variables` set, the entry is not set to prompt, its variables
/// are all in fields a default can fill (username, password, domain, private
/// key), and once they are taken out it has no secret of its own (so the
/// default's password is never paired with a literal one, or the other way
/// round). `None` otherwise, including for an entry with no variables. The
/// caller decides that the user has set none of them: a user who has set
/// some is asked for the rest, never given a mix of theirs and the folder's.
pub fn defaults_for_variables(
    e: &AddressBookEntry,
    defaults: &FolderDefaults,
) -> Option<AddressBookEntry> {
    if entry_credential_variables(e).is_empty() || e.prompt_credentials == Some(true) {
        return None;
    }
    let d = defaults.get(&e.session_type)?;
    if !d.cover_variables || !d.has_secret() {
        return None;
    }
    let mut out = e.clone();
    for f in [
        &mut out.username,
        &mut out.password,
        &mut out.domain,
        &mut out.private_key,
    ] {
        if f.as_deref().is_some_and(is_credential_variable) {
            *f = None;
        }
    }
    // A variable left in a field a default cannot fill (an RD Gateway or
    // container credential): the defaults do not cover this entry.
    if !entry_credential_variables(&out).is_empty() {
        return None;
    }
    if !apply_folder_defaults(&mut out, defaults) {
        return None;
    }
    // Defaults that are themselves variables (`$tenant_password`) cannot stand
    // in for the user's: the fallback is for a shared account.
    entry_credential_variables(&out).is_empty().then_some(out)
}

/// What the defaults walk reads per folder: its own `.defaults`, and whether
/// its `.config` lets it inherit from the parent. A trait so the walk in
/// `resolve_effective_defaults` is unit-testable without a Vault; both
/// `VaultClient` and the multi-backend router implement it.
#[allow(async_fn_in_trait)]
pub trait DefaultsSource {
    /// The folder's own `.defaults`; `None` when it has none.
    async fn folder_defaults(
        &self,
        scope: &str,
        folder: &str,
    ) -> Result<Option<FolderDefaults>, VaultError>;

    /// Whether the folder's parent may lend it defaults: see
    /// `FolderConfig::shares_parent_audience`. A folder with no `.config`
    /// does not inherit, which is how `resolve_folder_access` treats it too.
    async fn takes_parent_defaults(&self, scope: &str, folder: &str) -> Result<bool, VaultError>;
}

/// The defaults that apply to entries in `folder`: its own `.defaults`, then
/// each ancestor's for any session type still unset, walking up only while
/// the folder just visited is seen by exactly its parent's audience
/// (`FolderConfig::shares_parent_audience`).
///
/// A secret set on a parent must reach only people who could already reach
/// the parent. A folder with `inherit_from_parent: false` is isolated, and
/// one that inherits but also grants groups or users of its own admits
/// people the parent doesn't, so the walk stops at either: otherwise a
/// subfolder shared with a contractor through `allowed_users` would hand
/// them the parent's key. That folder's own `.defaults` still apply to its
/// entries. `None` when no folder on the walk has any.
pub async fn resolve_effective_defaults<S: DefaultsSource>(
    src: &S,
    scope: &str,
    folder: &str,
) -> Result<Option<FolderDefaults>, VaultError> {
    let mut merged = FolderDefaults::new();
    let mut path = folder.to_string();
    loop {
        if let Some(d) = src.folder_defaults(scope, &path).await? {
            for (session_type, creds) in d {
                merged.entry(session_type).or_insert(creds);
            }
        }
        // Top-level folder: nothing above it to consult.
        let Some(i) = path.rfind('/') else { break };
        // Isolated folder: what its parent lends stops here.
        if !src.takes_parent_defaults(scope, &path).await? {
            break;
        }
        path.truncate(i);
    }
    Ok(if merged.is_empty() {
        None
    } else {
        Some(merged)
    })
}

impl DefaultsSource for VaultClient {
    async fn folder_defaults(
        &self,
        scope: &str,
        folder: &str,
    ) -> Result<Option<FolderDefaults>, VaultError> {
        match self.get_folder_defaults(scope, folder).await {
            Ok(d) => Ok(Some(d)),
            Err(VaultError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn takes_parent_defaults(&self, scope: &str, folder: &str) -> Result<bool, VaultError> {
        match self.get_folder_config(scope, folder).await {
            Ok(c) => Ok(c.shares_parent_audience()),
            Err(VaultError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

impl FolderConfig {
    /// Whether exactly the parent's audience can open this folder: it
    /// inherits the parent's access and grants nobody of its own. Only then
    /// may the parent's `.defaults` flow into it; access is a union, so a
    /// folder that inherits and also has `allowed_groups` / `allowed_users`
    /// admits people the parent does not.
    pub fn shares_parent_audience(&self) -> bool {
        self.inherit_from_parent && self.allowed_groups.is_empty() && self.allowed_users.is_empty()
    }

    /// Whether this folder's own settings let `who` in: a shared group, or
    /// their email in `allowed_users`. Inheritance is the caller's concern.
    pub fn grants(&self, who: FolderSubject<'_>) -> bool {
        if self
            .allowed_groups
            .iter()
            .any(|g| who.groups.iter().any(|ug| ug == g))
        {
            return true;
        }
        match who.email.map(str::trim) {
            Some(email) if !email.is_empty() => self
                .allowed_users
                .iter()
                .any(|u| u.trim().eq_ignore_ascii_case(email)),
            _ => false,
        }
    }
}

/// A connection entry stored in Vault.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AddressBookEntry {
    /// Session type of an entry in the single-protocol form ("ssh", "rdp",
    /// "vnc", "web", ...). Empty, and not stored, for an entry that lists
    /// its `protocols` instead (see `crate::entry_protocols`).
    #[serde(rename = "type", default, skip_serializing_if = "String::is_empty")]
    pub session_type: String,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub url: Option<String>,
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balance_info: Option<String>,
    pub security: Option<String>,
    /// RDP server keyboard layout (guacd `server-layout`, e.g. "en-gb-qwerty").
    /// None/empty lets guacd use its default (en-us-qwerty).
    pub server_layout: Option<String>,
    pub ignore_cert: Option<bool>,
    pub display_name: Option<String>,
    /// Override drive/file transfer setting for this entry.
    pub enable_drive: Option<bool>,
    /// Enable RDP printer redirection (PDF print jobs are delivered to the browser).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_printing: Option<bool>,
    /// Display name advertised for the redirected RDP printer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub printer_name: Option<String>,
    /// NLA auth package: "kerberos", "ntlm", or empty (negotiate).
    pub auth_pkg: Option<String>,
    /// Kerberos KDC URL (optional).
    pub kdc_url: Option<String>,
    /// Whether to prompt for credentials at connect time (even if stored creds exist).
    pub prompt_credentials: Option<bool>,
    /// RDP or VNC: connect with no password and no prompt, for an account or
    /// server that takes none, such as a shared kiosk login (#425).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_password: Option<bool>,
    /// VNC color depth (8, 16, 24, 32). Default: 24.
    pub color_depth: Option<u8>,
    /// Multi-hop SSH tunnel jump hosts (ordered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_hosts: Option<Vec<tunnel::JumpHost>>,
    /// Legacy: single SSH tunnel jump host (migrated to jump_hosts on read).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_host: Option<String>,
    /// Legacy: SSH tunnel jump port (default: 22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_port: Option<u16>,
    /// Legacy: SSH tunnel jump username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_username: Option<String>,
    /// Legacy: SSH tunnel jump password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_password: Option<String>,
    /// Legacy: SSH tunnel jump private key (PEM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_private_key: Option<String>,
    /// RDP RemoteApp program path (RAIL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_app: Option<String>,
    /// RDP RemoteApp working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_app_dir: Option<String>,
    /// RDP RemoteApp command-line arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_app_args: Option<String>,
    /// Override recording enabled/disabled for this entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_recording: Option<bool>,
    /// Maximum number of recordings to keep for this entry (0 = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_recordings: Option<u32>,
    /// Enable SSH typescript recording for this entry (#159). Default off
    /// (per-connection opt-in). Only effective for SSH sessions and only
    /// when `[recording].typescript_path` is configured globally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_typescript: Option<bool>,
    /// Login script filename (relative to login_scripts_dir) to run after browser spawns.
    /// Only applicable to web sessions. The script receives CDP port and credentials
    /// via environment variables and stdin JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_script: Option<String>,
    /// Autofill credentials for web sessions. JSON array of objects:
    /// [{"url": "https://example.com", "username": "$USERNAME", "password": "$PASSWORD"}]
    /// $USERNAME and $PASSWORD are substituted from the entry's credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autofill: Option<String>,
    /// Allowed domains for web sessions. Container mode: enforced by
    /// rustguac's proxy. Host mode: Chromium `--host-rules`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_domains: Option<Vec<String>>,
    /// Web: "chromium" or "firefox"; unset = site default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    /// Web: "container" or "host"; unset = site default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_mode: Option<String>,
    /// Web: "direct" or an `[web.upstreams]` name; unset = site default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_proxy: Option<String>,
    /// Web: false relays to the upstream unfiltered; unset = site default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_proxy_filter: Option<bool>,
    /// Web, container mode: kiosk, URL lists, CA certificates, extra policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_policy: Option<crate::web::policy::WebEntryPolicy>,
    /// VNC: resize the server's screen to the browser window. Off unless set:
    /// only servers with a virtual screen (Xvnc, TigerVNC) can resize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vnc_resize: Option<bool>,
    /// VNC network preset: `auto`, `lan`, `wan` or `slow`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vnc_network: Option<String>,
    /// Disable clipboard copy (server → client). Prevents copying from the remote session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_copy: Option<bool>,
    /// Disable clipboard paste (client → server). Prevents pasting into the remote session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_paste: Option<bool>,
    /// Optional banner text shown before the session starts. User must click Continue to proceed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    /// Enable RDP Graphics Pipeline Extension (GFX). Enables RemoteFX codec for better video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_gfx: Option<bool>,
    /// RDP: connect to the console (admin) session, like `mstsc /admin`.
    /// Also bypasses RD Connection Broker load balancing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp_console: Option<bool>,
    /// RDP: how a browser resize reaches the server: `display-update`
    /// (default), `reconnect` or `none`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp_resize_method: Option<String>,
    /// Enable desktop composition (DWM). Improves video overlay rendering in RDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_desktop_composition: Option<bool>,
    /// Show the remote desktop wallpaper. Disabled by default to save bandwidth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_wallpaper: Option<bool>,
    /// Enable window/control theming (visual styles). Disabled by default to save bandwidth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_theming: Option<bool>,
    /// Show window contents while dragging. Disabled by default to save bandwidth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_full_window_drag: Option<bool>,
    /// Force lossless encoding (PNG only). Better for text-heavy, low-bandwidth sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_lossless: Option<bool>,
    /// Enable H.264 passthrough. Passes raw H.264 from xrdp to browser WebCodecs decoder.
    /// Requires GFX enabled and xrdp with x264 on the target. Default: true when GFX enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_h264: Option<bool>,
    /// Docker image for VDI sessions (e.g. "myregistry/desktop:latest").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
    /// CPU limit override for VDI container (fractional cores). Uses config default if unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_cpu_limit: Option<f64>,
    /// Memory limit override for VDI container in MB. Uses config default if unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_memory_limit: Option<u64>,
    /// Extra environment variables for VDI container (key=value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_env: Option<std::collections::HashMap<String, String>>,
    /// Override idle timeout for VDI container in minutes. Uses global default if unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_idle_timeout_mins: Option<u64>,
    /// Optional fixed username for the VDI container's RDP login. When set,
    /// rustguac uses this username for the RDP connect into the container
    /// instead of deriving one from the operator's identity. Useful when the
    /// container image has a baked-in user that doesn't honour the
    /// VDI_USERNAME env var.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_username: Option<String>,
    /// Optional fixed password matching `container_username`. When set,
    /// rustguac uses this password for the RDP connect instead of
    /// generating an ephemeral one. Stored in Vault alongside the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_password: Option<String>,
    /// Allow users to generate a Share URL for sessions from this entry.
    /// Default: false (admin must opt in per entry). Gates the Share
    /// button in the Connections Active Sessions card — when `false`,
    /// `SessionInfo.share_url` is serialised as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_sharing: Option<bool>,
    /// GitHub #103: when true and this is the calling user's ONLY visible
    /// entry, the Connections page auto-connects to it on first load.
    /// Admin opt-in per entry. No effect for users with more than one
    /// visible entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_open_if_singleton: Option<bool>,
    /// GitHub #154: when true, the client enters fullscreen on first user
    /// gesture after connect and locks the Escape key (Chromium) so it
    /// reaches the remote session instead of exiting fullscreen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fullscreen_on_connect: Option<bool>,
    /// When true, the clipboard/files side tabs auto-hide when idle and
    /// reappear when the pointer nears the left edge of the display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autohide_side_tabs: Option<bool>,
    /// SPICE: connect using TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spice_tls: Option<bool>,
    /// SPICE: TLS port (if the encrypted port differs from `port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spice_tls_port: Option<u16>,
    /// SPICE: PEM CA certificate for verifying the server TLS (e.g. a Proxmox cluster CA).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spice_ca_cert: Option<String>,
    /// SPICE: expected TLS certificate subject (Proxmox "host-subject").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spice_cert_subject: Option<String>,
    /// SPICE: proxy URL, e.g. a Proxmox SPICE proxy "http://host:3128".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spice_proxy: Option<String>,
    /// Proxmox VE console: PVE API base URL, full URL incl. scheme + port
    /// (e.g. "https://pve.example.com:8006").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxmox_url: Option<String>,
    /// Proxmox node name hosting the VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxmox_node: Option<String>,
    /// Proxmox VM id (QEMU) whose console to open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxmox_vmid: Option<u32>,
    /// Proxmox API token id ("user@realm!tokenname") — non-secret, shown in the
    /// UI (User column).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxmox_token_id: Option<String>,
    /// Proxmox API token secret (UUID). Credential — never returned to the
    /// browser (see EntryInfo::has_proxmox_token_secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxmox_token_secret: Option<String>,
    /// Verify the PVE API + SPICE-proxy TLS certificate (default false; PVE
    /// ships a self-signed cluster cert).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxmox_verify_tls: Option<bool>,
    /// Total number of monitors to offer for SPICE/Proxmox multi-monitor
    /// (default 1 = single monitor). guacd is told `secondary-monitors =
    /// max_monitors - 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_monitors: Option<u32>,
    /// SSH terminal font size in points (default: 12). Only applies to SSH
    /// sessions. Lets operators tune readability independently of display DPI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_font_size: Option<u32>,
    /// SSH terminal colours (`gray-black`, `white-black`, `green-black`,
    /// `black-white`). None uses guacd's default, `gray-black`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_color_scheme: Option<String>,
    /// SSH: a command to run instead of the login shell, for example a
    /// database client (`psql -h db.internal -U alice appdb`). The session
    /// ends when it exits. Shown to everyone who can see the entry, so never
    /// a place for a password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_command: Option<String>,
    /// A script from `pre_connect_scripts_dir` to run before connecting
    /// (#329), for example to power on a VM. Saved entries only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_connect_script: Option<String>,
    /// Wake-on-LAN: send a magic packet to wake the target before connecting.
    /// Passed through to guacd's `wol-send-packet` param (SSH/RDP/VNC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wol_send_packet: Option<bool>,
    /// Wake-on-LAN: target MAC address (e.g. "00:11:22:33:44:55"). Required
    /// when `wol_send_packet` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wol_mac_addr: Option<String>,
    /// Wake-on-LAN: broadcast address to send the magic packet to
    /// (default guacd value: 255.255.255.255).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wol_broadcast_addr: Option<String>,
    /// Wake-on-LAN: UDP port for the magic packet (default guacd value: 9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wol_udp_port: Option<u16>,
    /// Wake-on-LAN: seconds to wait after sending the packet before attempting
    /// to connect, giving the host time to boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wol_wait_time: Option<u32>,
    /// Stable id of the record this entry is synced from, set by the source
    /// (the NetBox webhook sends `netbox:device:<id>`). `PUT ...?move=true`
    /// matches an existing entry on this, never on its name, so a device
    /// that changes folder or name is moved rather than duplicated. Never
    /// used to connect. Preserved on update when the request omits it, as
    /// the edit form does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// The ways to connect to this host (#296), the primary first. Each
    /// inherits the fields above and overrides any of them. Absent for an
    /// entry in the single-protocol form, which has a top-level `type`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<Vec<crate::entry_protocols::ProtocolEntry>>,
    /// Who may use this entry, within the folder's audience: OIDC groups,
    /// as in a folder `.config`. Unset or empty: everyone who can open the
    /// folder. A protocol's own rule replaces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_groups: Option<Vec<String>>,
    /// Login emails allowed to use this entry, alongside `allowed_groups`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_users: Option<Vec<String>>,
}

impl AddressBookEntry {
    /// Migrate legacy flat jump_host fields into the jump_hosts array.
    /// If `jump_hosts` is already set, this is a no-op.
    pub fn normalize_jump_hosts(&mut self) {
        if self.jump_hosts.is_some() {
            return;
        }
        if let Some(ref host) = self.jump_host {
            if !host.is_empty() {
                self.jump_hosts = Some(vec![tunnel::JumpHost {
                    hostname: host.clone(),
                    port: self.jump_port.unwrap_or(22),
                    username: self.jump_username.clone().unwrap_or_default(),
                    password: self.jump_password.clone(),
                    private_key: self.jump_private_key.clone(),
                    host_key: None,
                }]);
            }
        }
        // Clear legacy fields so they don't get written back
        self.jump_host = None;
        self.jump_port = None;
        self.jump_username = None;
        self.jump_password = None;
        self.jump_private_key = None;
    }
}

/// Entry metadata returned to non-admin users (credentials stripped).
#[derive(Debug, Clone, Serialize)]
pub struct EntryInfo {
    pub name: String,
    pub session_type: String,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub display_name: Option<String>,
    pub domain: Option<String>,
    pub gateway_hostname: Option<String>,
    pub gateway_port: Option<u16>,
    pub gateway_username: Option<String>,
    pub gateway_domain: Option<String>,
    pub load_balance_info: Option<String>,
    pub has_gateway_password: bool,
    pub security: Option<String>,
    /// RDP keyboard layout. The entry editor loads it from here, so without
    /// it every save of an RDP entry reset the layout to the default (#356).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_layout: Option<String>,
    pub ignore_cert: Option<bool>,
    pub enable_drive: Option<bool>,
    /// Enable RDP printer redirection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_printing: Option<bool>,
    pub printer_name: Option<String>,
    /// NLA auth package: "kerberos", "ntlm", or empty (negotiate).
    pub auth_pkg: Option<String>,
    /// Kerberos KDC URL (optional).
    pub kdc_url: Option<String>,
    /// Whether to prompt for credentials at connect time.
    pub prompt_credentials: Option<bool>,
    /// RDP or VNC: connect with no password and no prompt (#425).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_password: Option<bool>,
    /// Whether the entry can authenticate without prompting: a stored
    /// password or private key of its own, or folder defaults for its type.
    pub has_credentials: bool,
    /// True when `has_credentials` comes from folder defaults rather than
    /// the entry itself. Omitted when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub inherited_credentials: bool,
    /// True when the folder's defaults stand in for this entry's credential
    /// variables while the user has set none of them (#297), so unset
    /// variables are optional, not "credentials needed". Omitted when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub variables_fallback: bool,
    /// VNC color depth.
    pub color_depth: Option<u8>,
    /// SSH tunnel jump hosts (no credentials exposed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jump_hosts: Option<Vec<tunnel::JumpHostInfo>>,
    /// RDP RemoteApp program path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_app: Option<String>,
    /// RDP RemoteApp working directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_app_dir: Option<String>,
    /// RDP RemoteApp command-line arguments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_app_args: Option<String>,
    /// Override recording enabled/disabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_recording: Option<bool>,
    /// Maximum recordings to keep for this entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_recordings: Option<u32>,
    /// Enable SSH typescript recording for this entry (#159).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_typescript: Option<bool>,
    /// Login script filename (web sessions only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_script: Option<String>,
    /// Autofill credentials JSON (web sessions only). Contains $PASSWORD placeholders, not actual values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autofill: Option<String>,
    /// Allowed domains for web sessions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_proxy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_proxy_filter: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_policy: Option<crate::web::policy::WebEntryPolicy>,
    /// VNC: resize the server's screen to the browser window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vnc_resize: Option<bool>,
    /// VNC network preset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vnc_network: Option<String>,
    /// Disable clipboard copy (server → client).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_copy: Option<bool>,
    /// Disable clipboard paste (client → server).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_paste: Option<bool>,
    /// Banner text shown before session starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    /// Credential variable names referenced by this entry (e.g. ["corp_user", "corp_password"]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub credential_variables: Vec<String>,
    /// Enable RDP Graphics Pipeline Extension (GFX).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_gfx: Option<bool>,
    /// RDP: connect to the console (admin) session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_console: Option<bool>,
    /// RDP: resize method (`display-update`, `reconnect`, `none`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_resize_method: Option<String>,
    /// Enable desktop composition (DWM).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_desktop_composition: Option<bool>,
    /// Show the remote desktop wallpaper.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_wallpaper: Option<bool>,
    /// Enable window/control theming (visual styles).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_theming: Option<bool>,
    /// Show window contents while dragging.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_full_window_drag: Option<bool>,
    /// Force lossless encoding (PNG only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_lossless: Option<bool>,
    /// Enable H.264 passthrough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_h264: Option<bool>,
    /// Docker image for VDI sessions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
    /// CPU limit for VDI container (cores, e.g. 2.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_cpu_limit: Option<f64>,
    /// Memory limit for VDI container (bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_memory_limit: Option<u64>,
    /// Environment variables to inject into the VDI container.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_env: Option<std::collections::HashMap<String, String>>,
    /// Idle timeout for VDI container in minutes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_idle_timeout_mins: Option<u64>,
    /// Optional fixed VDI container username (for images with baked-in
    /// accounts that don't honour VDI_USERNAME).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_username: Option<String>,
    /// Whether a fixed VDI container password is stored on this entry.
    /// The actual value is never serialised back to clients.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub has_container_password: bool,
    /// Whether users can generate Share URLs for sessions of this entry.
    /// Defaults to false — admin must opt in per entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_sharing: Option<bool>,
    /// Auto-open on login when this is the user's only visible entry (#103).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_open_if_singleton: Option<bool>,
    /// Open the client in fullscreen on connect (#154).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fullscreen_on_connect: Option<bool>,
    /// Auto-hide the clipboard/files side tabs when idle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autohide_side_tabs: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spice_tls: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spice_tls_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spice_ca_cert: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spice_cert_subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spice_proxy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxmox_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxmox_node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxmox_vmid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxmox_verify_tls: Option<bool>,
    /// Proxmox token id (non-secret; shown in the User column).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxmox_token_id: Option<String>,
    /// Whether a Proxmox token secret is stored (the secret itself is never
    /// returned; the UI shows "leave blank to keep").
    pub has_proxmox_token_secret: bool,
    /// Total monitors offered (SPICE/Proxmox multi-monitor); 1 = single.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_monitors: Option<u32>,
    /// SSH terminal font size in points (SSH only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_font_size: Option<u32>,
    /// SSH terminal colour scheme (SSH only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_color_scheme: Option<String>,
    /// SSH: the command run instead of the login shell (SSH only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_command: Option<String>,
    /// The script run before connecting (#329).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_connect_script: Option<String>,
    /// Wake-on-LAN: send a magic packet before connecting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wol_send_packet: Option<bool>,
    /// Wake-on-LAN: target MAC address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wol_mac_addr: Option<String>,
    /// Wake-on-LAN: broadcast address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wol_broadcast_addr: Option<String>,
    /// Wake-on-LAN: UDP port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wol_udp_port: Option<u16>,
    /// Wake-on-LAN: wait time (seconds) after sending the packet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wol_wait_time: Option<u32>,
    /// Stable id of the record this entry is synced from (see
    /// `AddressBookEntry::external_id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// Name of the protocol the fields above describe: the first one the
    /// caller may use, the primary unless it is closed to them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Every protocol the caller may use, in order, each described as the
    /// fields above describe the first (#296). Empty inside a protocol.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<EntryInfo>,
    /// Connection editors only: the access rule set at this level (the host's on the
    /// entry, the protocol's own on a protocol).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_groups: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_users: Option<Vec<String>>,
    /// Connection editors only: the fields set at this level, as stored, for
    /// the editor: the host's own on the entry, a protocol's overrides on a
    /// protocol. Secrets appear only as `has_<field>` flags.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<serde_json::Value>,
}

impl EntryInfo {
    /// Mark an entry as connectable through folder defaults when it has no
    /// secret of its own and the defaults cover its session type.
    pub fn apply_inherited(&mut self, e: &AddressBookEntry, defaults: Option<&FolderDefaults>) {
        if defaults.is_some_and(|d| defaults_for_variables(e, d).is_some()) {
            self.variables_fallback = true;
        }
        // An entry with secrets of its own, or one set to prompt, never uses
        // the folder's, so it must not be labelled as if it did.
        if self.has_credentials || !entry_takes_folder_defaults(e) {
            return;
        }
        if let Some(d) = defaults.and_then(|d| d.get(&e.session_type)) {
            if d.has_secret() {
                self.has_credentials = true;
                self.inherited_credentials = true;
                self.credential_variables = connect_credential_variables(e, defaults);
            }
        }
    }
}

impl From<(&str, &AddressBookEntry)> for EntryInfo {
    fn from((name, e): (&str, &AddressBookEntry)) -> Self {
        let jump_hosts = e.jump_hosts.as_ref().map(|hops| {
            hops.iter()
                .map(|h| tunnel::JumpHostInfo {
                    hostname: h.hostname.clone(),
                    port: h.port,
                    username: h.username.clone(),
                    host_key_fingerprint: h
                        .host_key
                        .as_ref()
                        .and_then(|k| tunnel::fingerprint_openssh_key(k).ok()),
                })
                .collect()
        });
        Self {
            name: name.to_string(),
            session_type: e.session_type.clone(),
            hostname: e.hostname.clone(),
            port: e.port,
            username: e.username.clone(),
            url: e.url.clone(),
            display_name: e.display_name.clone(),
            domain: e.domain.clone(),
            gateway_hostname: e.gateway_hostname.clone(),
            gateway_port: e.gateway_port,
            gateway_username: e.gateway_username.clone(),
            gateway_domain: e.gateway_domain.clone(),
            load_balance_info: e.load_balance_info.clone(),
            has_gateway_password: e.gateway_password.as_ref().is_some_and(|p| !p.is_empty()),
            security: e.security.clone(),
            server_layout: e.server_layout.clone(),
            ignore_cert: e.ignore_cert,
            enable_drive: e.enable_drive,
            enable_printing: e.enable_printing,
            printer_name: e.printer_name.clone(),
            auth_pkg: e.auth_pkg.clone(),
            kdc_url: e.kdc_url.clone(),
            prompt_credentials: e.prompt_credentials,
            no_password: e.no_password,
            has_credentials: entry_has_own_credentials(e) || entry_connects_without_password(e),
            inherited_credentials: false,
            variables_fallback: false,
            color_depth: e.color_depth,
            jump_hosts,
            remote_app: e.remote_app.clone(),
            remote_app_dir: e.remote_app_dir.clone(),
            remote_app_args: e.remote_app_args.clone(),
            enable_recording: e.enable_recording,
            max_recordings: e.max_recordings,
            record_typescript: e.record_typescript,
            login_script: e.login_script.clone(),
            autofill: e.autofill.clone(),
            allowed_domains: e.allowed_domains.clone(),
            browser: e.browser.clone(),
            web_mode: e.web_mode.clone(),
            web_proxy: e.web_proxy.clone(),
            web_proxy_filter: e.web_proxy_filter,
            web_policy: e.web_policy.clone(),
            vnc_resize: e.vnc_resize,
            vnc_network: e.vnc_network.clone(),
            disable_copy: e.disable_copy,
            disable_paste: e.disable_paste,
            banner: e.banner.clone(),
            credential_variables: entry_credential_variables(e),
            enable_gfx: e.enable_gfx,
            rdp_console: e.rdp_console,
            rdp_resize_method: e.rdp_resize_method.clone(),
            enable_desktop_composition: e.enable_desktop_composition,
            enable_wallpaper: e.enable_wallpaper,
            enable_theming: e.enable_theming,
            enable_full_window_drag: e.enable_full_window_drag,
            force_lossless: e.force_lossless,
            enable_h264: e.enable_h264,
            container_image: e.container_image.clone(),
            container_cpu_limit: e.container_cpu_limit,
            container_memory_limit: e.container_memory_limit,
            container_env: e.container_env.clone(),
            container_idle_timeout_mins: e.container_idle_timeout_mins,
            container_username: e.container_username.clone(),
            has_container_password: e.container_password.as_ref().is_some_and(|p| !p.is_empty()),
            allow_sharing: e.allow_sharing,
            auto_open_if_singleton: e.auto_open_if_singleton,
            fullscreen_on_connect: e.fullscreen_on_connect,
            autohide_side_tabs: e.autohide_side_tabs,
            spice_tls: e.spice_tls,
            spice_tls_port: e.spice_tls_port,
            spice_ca_cert: e.spice_ca_cert.clone(),
            spice_cert_subject: e.spice_cert_subject.clone(),
            spice_proxy: e.spice_proxy.clone(),
            proxmox_url: e.proxmox_url.clone(),
            proxmox_node: e.proxmox_node.clone(),
            proxmox_vmid: e.proxmox_vmid,
            proxmox_verify_tls: e.proxmox_verify_tls,
            proxmox_token_id: e.proxmox_token_id.clone(),
            has_proxmox_token_secret: e
                .proxmox_token_secret
                .as_ref()
                .is_some_and(|t| !t.is_empty()),
            max_monitors: e.max_monitors,
            ssh_font_size: e.ssh_font_size,
            ssh_color_scheme: e.ssh_color_scheme.clone(),
            ssh_command: e.ssh_command.clone(),
            pre_connect_script: e.pre_connect_script.clone(),
            wol_send_packet: e.wol_send_packet,
            wol_mac_addr: e.wol_mac_addr.clone(),
            wol_broadcast_addr: e.wol_broadcast_addr.clone(),
            wol_udp_port: e.wol_udp_port,
            wol_wait_time: e.wol_wait_time,
            external_id: e.external_id.clone(),
            protocol: None,
            protocols: Vec::new(),
            allowed_groups: None,
            allowed_users: None,
            settings: None,
        }
    }
}

impl EntryInfo {
    /// What `who` may see of an entry: the fields of the first protocol they
    /// may use, and every protocol they may use under `protocols`. `None`
    /// when they may use none, so the entry is not shown at all. `who` is
    /// `None` for a connection editor (`connections.edit`), who sees every
    /// protocol, the access rules and each level's own fields (secrets as
    /// flags only).
    pub fn for_viewer(
        name: &str,
        e: &AddressBookEntry,
        defaults: Option<&FolderDefaults>,
        who: Option<FolderSubject<'_>>,
    ) -> Option<EntryInfo> {
        use crate::entry_protocols::{editor_settings, host_settings};
        let editor = who.is_none();
        let mut protocols: Vec<EntryInfo> = e
            .visible_protocols(who)
            .into_iter()
            .map(|(p, eff)| {
                let mut info = EntryInfo::from((name, &eff));
                info.apply_inherited(&eff, defaults);
                info.protocol = Some(p.name().to_string());
                if editor {
                    info.allowed_groups = p.allowed_groups.clone();
                    info.allowed_users = p.allowed_users.clone();
                    info.settings = Some(editor_settings(&p.settings));
                }
                info
            })
            .collect();
        if protocols.is_empty() {
            return None;
        }
        let mut top = protocols[0].clone();
        top.allowed_groups = None;
        top.allowed_users = None;
        top.settings = None;
        if editor {
            let (host, _) = e.split();
            top.allowed_groups = host.allowed_groups.clone();
            top.allowed_users = host.allowed_users.clone();
            top.settings = Some(editor_settings(&host_settings(&host)));
        }
        for p in &mut protocols {
            p.protocols = Vec::new();
        }
        top.protocols = protocols;
        Some(top)
    }
}

/// Folder info returned to users.
#[derive(Debug, Clone, Serialize)]
pub struct FolderInfo {
    pub name: String,
    pub description: String,
    /// Title to show for the folder; empty when none is set (show the name).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    /// "shared" or "instance"
    pub scope: String,
    /// Full path from scope root (e.g. "Clients/Acme"). Same as name for top-level folders.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Whether this folder has subfolders (for lazy tree loading).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_children: Option<bool>,
}

// ── Vault client ──

pub struct VaultClient {
    http: reqwest::Client,
    addr: String,
    mount: String,
    base_path: String,
    namespace: Option<String>,
    instance_name: Option<String>,
    token: Arc<RwLock<String>>,
    role_id: String,
    secret_id: String,
    jwt_auth: Option<crate::config::VaultJwtAuth>,
    token_file: Option<std::path::PathBuf>,
}

/// The external token manager owns renewal and rotation. Never cache the file's
/// content, include it in errors, or fall back to another identity when unreadable.
async fn read_token_file(path: &std::path::Path) -> Result<String, VaultError> {
    let file = tokio::fs::File::open(path).await.map_err(|e| {
        VaultError::Auth(format!(
            "cannot open external token file {}: {}",
            path.display(),
            e.kind()
        ))
    })?;
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| VaultError::Auth("cannot read external token file".into()))?;
    if bytes.len() > 65536 {
        return Err(VaultError::Auth("external token exceeds size limit".into()));
    }
    let raw = String::from_utf8(bytes)
        .map_err(|_| VaultError::Auth("external token is not UTF-8".into()))?;
    let token = raw.trim();
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(VaultError::Auth(
            "external token is empty or malformed".into(),
        ));
    }
    Ok(token.into())
}

/// The workload identity JWT for a login: read from `path`, or printed by
/// `token_command`. Errors never include the token or the command's output,
/// which could carry it.
async fn fetch_workload_jwt(cfg: &crate::config::VaultJwtAuth) -> Result<String, VaultError> {
    let raw = if let Some(path) = cfg.path.as_deref().filter(|p| !p.trim().is_empty()) {
        tokio::fs::read_to_string(path).await.map_err(|e| {
            VaultError::Auth(format!("cannot read workload identity token: {}", e.kind()))
        })?
    } else if let Some([program, args @ ..]) = cfg.token_command.as_deref() {
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let timeout = std::time::Duration::from_secs(cfg.token_command_timeout_secs.max(1));
        let out = match tokio::time::timeout(timeout, cmd.output()).await {
            Err(_) => {
                return Err(VaultError::Auth(format!(
                    "jwt_auth.token_command did not finish within {}s",
                    timeout.as_secs()
                )))
            }
            Ok(Err(e)) => {
                return Err(VaultError::Auth(format!(
                    "jwt_auth.token_command could not run: {}",
                    e.kind()
                )))
            }
            Ok(Ok(out)) => out,
        };
        if !out.status.success() {
            return Err(VaultError::Auth(format!(
                "jwt_auth.token_command failed ({})",
                out.status
            )));
        }
        String::from_utf8(out.stdout)
            .map_err(|_| VaultError::Auth("jwt_auth.token_command printed non-UTF-8".into()))?
    } else {
        return Err(VaultError::Auth(
            "jwt_auth needs path or token_command".into(),
        ));
    };
    let jwt = raw.trim();
    if jwt.is_empty() {
        return Err(VaultError::Auth("workload identity token is empty".into()));
    }
    Ok(jwt.to_string())
}

impl VaultClient {
    /// Create a new Vault client and perform initial login.
    pub async fn new(config: &VaultConfig, secret_id: &str) -> Result<Self, VaultError> {
        if config.token_file.is_some() {
            config.login_secret("").map_err(VaultError::Auth)?;
        } else if let Some(ref jwt_auth) = config.jwt_auth {
            jwt_auth.validate().map_err(VaultError::Auth)?;
        } else if config.role_id.trim().is_empty() {
            return Err(VaultError::Auth(
                "AppRole role_id is required when jwt_auth is not configured".into(),
            ));
        }
        if config.tls_skip_verify {
            tracing::warn!(
                "Vault TLS certificate verification is DISABLED (tls_skip_verify = true)"
            );
        }
        let http = build_vault_http_client(config)?;

        let client = Self {
            http,
            addr: config.addr.trim_end_matches('/').to_string(),
            mount: config.mount.clone(),
            base_path: config.base_path.clone(),
            namespace: config.namespace.clone(),
            instance_name: config.instance_name.clone(),
            token: Arc::new(RwLock::new(String::new())),
            role_id: config.role_id.clone(),
            secret_id: secret_id.to_string(),
            jwt_auth: config.jwt_auth.clone(),
            token_file: config.token_file.clone(),
        };

        // Perform initial login
        let (token, _ttl) = client.login().await?;
        if let Some(ref path) = client.token_file {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let metadata = tokio::fs::metadata(path).await.map_err(|e| {
                    VaultError::Auth(format!(
                        "cannot inspect external token file {}: {}",
                        path.display(),
                        e.kind()
                    ))
                })?;
                if metadata.permissions().mode() & 0o044 != 0 {
                    tracing::warn!(path = %path.display(), "External Vault token file is group or world readable; restrict access to the token manager and rustguac");
                }
            }
            // Validate the externally issued identity before marking this backend
            // connected. Initial failures use the existing reconnect/status path.
            let response = client
                .request(reqwest::Method::GET, "/v1/auth/token/lookup-self", None)
                .await?;
            if !response.status().is_success() {
                return Err(VaultError::Auth(format!(
                    "external token lookup-self failed (HTTP {})",
                    response.status()
                )));
            }
        } else {
            *client.token.write().await = token;
        }

        Ok(client)
    }

    /// Log in and return (token, ttl_seconds). With `jwt_auth` the JWT is
    /// fetched again every time, so a rotated token (kubelet, Nomad,
    /// spiffe-helper, a metadata service) is always the one sent.
    async fn login(&self) -> Result<(String, u64), VaultError> {
        if let Some(ref path) = self.token_file {
            return Ok((read_token_file(path).await?, 0));
        }
        let (url, body) = if let Some(ref jwt_auth) = self.jwt_auth {
            let jwt = fetch_workload_jwt(jwt_auth).await?;
            (
                format!("{}/v1/auth/{}/login", self.addr, jwt_auth.mount),
                serde_json::json!({ "role": jwt_auth.role, "jwt": jwt }),
            )
        } else {
            (
                format!("{}/v1/auth/approle/login", self.addr),
                serde_json::json!({ "role_id": self.role_id, "secret_id": self.secret_id }),
            )
        };

        let mut req = self.http.post(&url).json(&body);
        if let Some(ref ns) = self.namespace {
            req = req.header("X-Vault-Namespace", ns.as_str());
        }

        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            if self.jwt_auth.is_some() {
                // An auth backend/proxy could reflect the submitted JWT. Never
                // include its response body in errors that reach the logs.
                return Err(VaultError::Auth(format!(
                    "JWT login failed — HTTP {} from {}",
                    status.as_u16(),
                    url,
                )));
            }
            let text = resp.text().await.unwrap_or_default();
            // Truncate response body — HTML error pages from reverse proxies are useless noise
            let body_preview = if text.len() > 200 {
                format!(
                    "{}... (truncated, {} bytes total)",
                    &text[..200],
                    text.len()
                )
            } else {
                text
            };
            return Err(VaultError::Auth(format!(
                "Vault login failed — HTTP {} from {} — response: {}",
                status.as_u16(),
                url,
                body_preview
            )));
        }

        let json: serde_json::Value = resp.json().await?;
        let token = json["auth"]["client_token"]
            .as_str()
            .ok_or_else(|| VaultError::Auth("no client_token in login response".into()))?
            .to_string();
        let ttl = json["auth"]["lease_duration"].as_u64().unwrap_or(3600);

        Ok((token, ttl))
    }

    /// Spawn a background task that renews the token at 50% of TTL.
    pub fn spawn_renewal_task(self: &Arc<Self>) {
        if self.token_file.is_some() {
            return; // Agent, not this process, owns these tokens.
        }
        let client = Arc::clone(self);
        tokio::spawn(async move {
            // Initial TTL — re-login to get it
            let mut ttl = match client.login().await {
                Ok((_, ttl)) => ttl,
                Err(_) => 3600,
            };

            loop {
                let sleep_secs = std::cmp::max(ttl / 2, 30);
                tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)).await;

                // Try to renew the existing token first
                let renewed = client.renew_token().await;
                match renewed {
                    Ok(new_ttl) => {
                        tracing::debug!("Vault token renewed, TTL: {}s", new_ttl);
                        ttl = new_ttl;
                    }
                    Err(_) => {
                        // Renewal failed — try full re-login
                        tracing::warn!("Vault token renewal failed, attempting re-login");
                        match client.login().await {
                            Ok((new_token, new_ttl)) => {
                                *client.token.write().await = new_token;
                                ttl = new_ttl;
                                tracing::info!("Vault re-login successful, TTL: {}s", new_ttl);
                            }
                            Err(e) => {
                                tracing::error!("Vault re-login failed: {}", e);
                                ttl = 60; // retry quickly
                            }
                        }
                    }
                }
            }
        });
    }

    /// Renew the current token. Returns new TTL.
    async fn renew_token(&self) -> Result<u64, VaultError> {
        let url = format!("{}/v1/auth/token/renew-self", self.addr);
        let token = self.token.read().await.clone();

        let mut req = self.http.post(&url).header("X-Vault-Token", &token);
        if let Some(ref ns) = self.namespace {
            req = req.header("X-Vault-Namespace", ns.as_str());
        }

        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(VaultError::Auth("token renewal failed".into()));
        }

        let json: serde_json::Value = resp.json().await?;
        Ok(json["auth"]["lease_duration"].as_u64().unwrap_or(3600))
    }

    /// Make an authenticated request to Vault. On 403, retry once after re-login
    /// or, for an externally managed token, only if the file now holds a new token.
    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<reqwest::Response, VaultError> {
        let url = format!("{}{}", self.addr, path);

        let do_request = |token: &str| {
            let mut req = self
                .http
                .request(method.clone(), &url)
                .header("X-Vault-Token", token);
            if let Some(ref ns) = self.namespace {
                req = req.header("X-Vault-Namespace", ns.as_str());
            }
            if let Some(b) = body {
                req = req.json(b);
            }
            req.send()
        };

        let token = match self.token_file {
            Some(ref path) => read_token_file(path).await?,
            None => self.token.read().await.clone(),
        };
        let resp = do_request(&token).await?;

        if resp.status() == reqwest::StatusCode::FORBIDDEN {
            if let Some(ref path) = self.token_file {
                let new_token = read_token_file(path).await?;
                return if new_token != token {
                    tracing::debug!("Vault 403, retrying with updated token file");
                    Ok(do_request(&new_token).await?)
                } else {
                    Ok(resp)
                };
            }
            // Re-login and retry once
            tracing::debug!("Vault 403, attempting re-login and retry");
            match self.login().await {
                Ok((new_token, _)) => {
                    *self.token.write().await = new_token.clone();
                    let resp = do_request(&new_token).await?;
                    Ok(resp)
                }
                Err(e) => Err(e),
            }
        } else {
            Ok(resp)
        }
    }

    // ── Path helpers ──

    fn data_path(&self, scope_prefix: &str, rest: &str) -> String {
        format!(
            "/v1/{}/data/{}/{}/{}",
            self.mount, self.base_path, scope_prefix, rest
        )
    }

    fn metadata_path(&self, scope_prefix: &str, rest: &str) -> String {
        format!(
            "/v1/{}/metadata/{}/{}/{}",
            self.mount, self.base_path, scope_prefix, rest
        )
    }

    // ── KV v2 operations ──

    /// List top-level folders for a single scope (`"shared"` or `"instance"`).
    ///
    /// Returns an empty vec (not an error) when the scope isn't applicable to
    /// this client — e.g. `"instance"` with no `instance_name` configured — so
    /// the multi-backend fan-out can call it unconditionally.
    pub async fn list_folders_in_scope(&self, scope: &str) -> Result<Vec<FolderInfo>, VaultError> {
        let prefix = match scope {
            "shared" => "shared".to_string(),
            "instance" => match &self.instance_name {
                Some(name) => format!("instance/{}", name),
                None => return Ok(Vec::new()),
            },
            _ => return Err(VaultError::BadName(format!("invalid scope: {}", scope))),
        };

        let mut folders = Vec::new();
        let path = format!("/v1/{}/metadata/{}/{}/", self.mount, self.base_path, prefix);
        match self.kv_list(&path).await {
            Ok(keys) => {
                for name in keys.iter().filter_map(|k| k.strip_suffix('/')) {
                    folders.push(FolderInfo {
                        name: name.to_string(),
                        description: String::new(),
                        display_name: String::new(),
                        scope: scope.to_string(),
                        path: Some(name.to_string()),
                        has_children: None, // enriched below
                    });
                }
            }
            Err(VaultError::NotFound) => {
                // No folders in this scope — that's fine
            }
            Err(e) => return Err(e),
        }

        // Enrich with descriptions and child detection
        for folder in &mut folders {
            if let Ok(config) = self.get_folder_config(&folder.scope, &folder.name).await {
                folder.description = config.description;
                folder.display_name = config.display_name;
            }
            // Check for subfolders by listing children
            if let Ok(children) = self.list_children(&folder.scope, &folder.name).await {
                folder.has_children = Some(children.iter().any(|c| c.strip_suffix('/').is_some()));
            }
        }

        Ok(folders)
    }

    /// List immediate children (subfolders and entries) at a given folder path.
    /// Subfolder names end with `/` in the returned list.
    pub async fn list_children(
        &self,
        scope: &str,
        folder_path: &str,
    ) -> Result<Vec<String>, VaultError> {
        validate_path(folder_path)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = format!("{}/", self.metadata_path(&scope_prefix, folder_path));
        self.kv_list(&path).await
    }

    /// List subfolders at a given path within a scope.
    /// Returns FolderInfo for each subfolder, with has_children populated.
    pub async fn list_subfolders(
        &self,
        scope: &str,
        parent_path: &str,
    ) -> Result<Vec<FolderInfo>, VaultError> {
        let children = self.list_children(scope, parent_path).await?;
        let mut folders = Vec::new();

        for key in &children {
            if let Some(name) = key.strip_suffix('/') {
                let full_path = format!("{}/{}", parent_path, name);
                let mut info = FolderInfo {
                    name: name.to_string(),
                    description: String::new(),
                    display_name: String::new(),
                    scope: scope.to_string(),
                    path: Some(full_path.clone()),
                    has_children: None,
                };
                // Enrich with description
                if let Ok(config) = self.get_folder_config(scope, &full_path).await {
                    info.description = config.description;
                    info.display_name = config.display_name;
                }
                // Check for grandchildren
                if let Ok(grandchildren) = self.list_children(scope, &full_path).await {
                    info.has_children =
                        Some(grandchildren.iter().any(|c| c.strip_suffix('/').is_some()));
                }
                folders.push(info);
            }
        }

        Ok(folders)
    }

    /// Get the .config for a folder in a specific scope.
    pub async fn get_folder_config(
        &self,
        scope: &str,
        folder: &str,
    ) -> Result<FolderConfig, VaultError> {
        validate_path(folder)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = self.data_path(&scope_prefix, &format!("{}/{}", folder, ".config"));
        let resp = self.request(reqwest::Method::GET, &path, None).await?;

        match resp.status().as_u16() {
            200 => {
                let json: serde_json::Value = resp.json().await?;
                let data = &json["data"]["data"];
                serde_json::from_value(data.clone())
                    .map_err(|e| VaultError::Parse(format!("invalid .config: {}", e)))
            }
            404 => Err(VaultError::NotFound),
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!("unexpected status {}", s))),
        }
    }

    /// Resolve whether `who` may access `folder` under `scope`.
    ///
    /// Checks the folder's own `allowed_groups` and `allowed_users` first
    /// (see `FolderConfig::grants`). If neither matches and the
    /// folder's `inherit_from_parent` is true, walks up the slash-separated
    /// path and evaluates each ancestor's config the same way. Returns `false`
    /// once a folder denies and doesn't inherit, or once the walk reaches the
    /// top-level folder with no match. Missing (`NotFound`) folder configs
    /// are treated as deny; other Vault errors propagate so callers can log.
    pub async fn resolve_folder_access(
        &self,
        scope: &str,
        folder: &str,
        who: FolderSubject<'_>,
    ) -> Result<bool, VaultError> {
        let mut current = folder.to_string();
        loop {
            let config = match self.get_folder_config(scope, &current).await {
                Ok(c) => c,
                Err(VaultError::NotFound) => return Ok(false),
                Err(e) => return Err(e),
            };
            if config.grants(who) {
                return Ok(true);
            }
            if !config.inherit_from_parent {
                return Ok(false);
            }
            // Walk to parent segment; stop at the top-level folder.
            match current.rsplit_once('/') {
                Some((parent, _)) if !parent.is_empty() => current = parent.to_string(),
                _ => return Ok(false),
            }
        }
    }

    /// List entry names in a folder (excludes the `.config` and `.defaults`
    /// sentinels).
    pub async fn list_entries(&self, scope: &str, folder: &str) -> Result<Vec<String>, VaultError> {
        validate_path(folder)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = format!("{}/", self.metadata_path(&scope_prefix, folder));
        let keys = self.kv_list(&path).await?;
        Ok(keys
            .into_iter()
            .filter(|k| k != ".config" && k != ".defaults")
            .collect())
    }

    /// Get a full entry (with credentials).
    pub async fn get_entry(
        &self,
        scope: &str,
        folder: &str,
        entry: &str,
    ) -> Result<AddressBookEntry, VaultError> {
        validate_path(folder)?;
        validate_name(entry)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = self.data_path(&scope_prefix, &format!("{}/{}", folder, entry));
        let resp = self.request(reqwest::Method::GET, &path, None).await?;

        match resp.status().as_u16() {
            200 => {
                let json: serde_json::Value = resp.json().await?;
                let data = &json["data"]["data"];
                let mut entry: AddressBookEntry = serde_json::from_value(data.clone())
                    .map_err(|e| VaultError::Parse(format!("invalid entry: {}", e)))?;
                entry.normalize_jump_hosts();
                Ok(entry)
            }
            404 => Err(VaultError::NotFound),
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!("unexpected status {}", s))),
        }
    }

    /// Write an entry to Vault.
    pub async fn put_entry(
        &self,
        scope: &str,
        folder: &str,
        entry: &str,
        data: &AddressBookEntry,
    ) -> Result<(), VaultError> {
        self.write_entry(scope, folder, entry, data, false)
            .await
            .map(|_| ())
    }

    /// Write an entry only if none exists at that path, enforced by Vault
    /// itself (KV v2 check-and-set with `cas: 0`) rather than by a read
    /// beforehand, so two writers cannot both pass the check. Returns
    /// `Ok(false)` when an entry is already there.
    pub async fn put_entry_if_absent(
        &self,
        scope: &str,
        folder: &str,
        entry: &str,
        data: &AddressBookEntry,
    ) -> Result<bool, VaultError> {
        self.write_entry(scope, folder, entry, data, true).await
    }

    async fn write_entry(
        &self,
        scope: &str,
        folder: &str,
        entry: &str,
        data: &AddressBookEntry,
        only_if_absent: bool,
    ) -> Result<bool, VaultError> {
        validate_path(folder)?;
        validate_name(entry)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = self.data_path(&scope_prefix, &format!("{}/{}", folder, entry));
        let body = if only_if_absent {
            serde_json::json!({ "options": { "cas": 0 }, "data": data })
        } else {
            serde_json::json!({ "data": data })
        };
        let resp = self
            .request(reqwest::Method::POST, &path, Some(&body))
            .await?;

        match resp.status().as_u16() {
            200 | 204 => Ok(true),
            403 => Err(VaultError::Forbidden),
            s => {
                let text = resp.text().await.unwrap_or_default();
                if only_if_absent && s == 400 && text.contains("check-and-set") {
                    return Ok(false);
                }
                Err(VaultError::Parse(format!(
                    "put entry failed ({}): {}",
                    s, text
                )))
            }
        }
    }

    /// Delete an entry (all versions via metadata endpoint).
    pub async fn delete_entry(
        &self,
        scope: &str,
        folder: &str,
        entry: &str,
    ) -> Result<(), VaultError> {
        validate_name(entry)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = self.metadata_path(&scope_prefix, &format!("{}/{}", folder, entry));
        let resp = self.request(reqwest::Method::DELETE, &path, None).await?;

        match resp.status().as_u16() {
            200 | 204 => Ok(()),
            404 => Err(VaultError::NotFound),
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!("delete entry failed ({})", s))),
        }
    }

    /// Write a folder's .config.
    pub async fn put_folder_config(
        &self,
        scope: &str,
        folder: &str,
        config: &FolderConfig,
    ) -> Result<(), VaultError> {
        self.write_folder_config(scope, folder, config, false)
            .await
            .map(|_| ())
    }

    /// Write a folder's .config only if it has none, enforced by Vault (KV
    /// v2 check-and-set with `cas: 0`), as `put_entry_if_absent` does for
    /// entries. Returns `Ok(false)` when a .config is already there, so
    /// creating a folder never replaces an existing folder's access rules
    /// (audit 2027-01, P3).
    pub async fn put_folder_config_if_absent(
        &self,
        scope: &str,
        folder: &str,
        config: &FolderConfig,
    ) -> Result<bool, VaultError> {
        self.write_folder_config(scope, folder, config, true).await
    }

    async fn write_folder_config(
        &self,
        scope: &str,
        folder: &str,
        config: &FolderConfig,
        only_if_absent: bool,
    ) -> Result<bool, VaultError> {
        validate_path(folder)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = self.data_path(&scope_prefix, &format!("{}/{}", folder, ".config"));
        let body = if only_if_absent {
            serde_json::json!({ "options": { "cas": 0 }, "data": config })
        } else {
            serde_json::json!({ "data": config })
        };
        let resp = self
            .request(reqwest::Method::POST, &path, Some(&body))
            .await?;

        match resp.status().as_u16() {
            200 | 204 => Ok(true),
            403 => Err(VaultError::Forbidden),
            s => {
                let text = resp.text().await.unwrap_or_default();
                if only_if_absent && s == 400 && text.contains("check-and-set") {
                    return Ok(false);
                }
                Err(VaultError::Parse(format!(
                    "put folder config failed ({}): {}",
                    s, text
                )))
            }
        }
    }

    /// Read a folder's `.defaults` (see `FolderDefaults`).
    pub async fn get_folder_defaults(
        &self,
        scope: &str,
        folder: &str,
    ) -> Result<FolderDefaults, VaultError> {
        validate_path(folder)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = self.data_path(&scope_prefix, &format!("{}/{}", folder, ".defaults"));
        let resp = self.request(reqwest::Method::GET, &path, None).await?;

        match resp.status().as_u16() {
            200 => {
                let json: serde_json::Value = resp.json().await?;
                let data = &json["data"]["data"];
                serde_json::from_value(data.clone())
                    .map_err(|e| VaultError::Parse(format!("invalid .defaults: {}", e)))
            }
            404 => Err(VaultError::NotFound),
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!("unexpected status {}", s))),
        }
    }

    /// Write a folder's `.defaults`. An empty map removes the key instead,
    /// so a folder with nothing to lend has no sentinel at all.
    pub async fn put_folder_defaults(
        &self,
        scope: &str,
        folder: &str,
        defaults: &FolderDefaults,
    ) -> Result<(), VaultError> {
        if defaults.is_empty() {
            return self.delete_folder_defaults(scope, folder).await;
        }
        validate_path(folder)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = self.data_path(&scope_prefix, &format!("{}/{}", folder, ".defaults"));
        let body = serde_json::json!({ "data": defaults });
        let resp = self
            .request(reqwest::Method::POST, &path, Some(&body))
            .await?;

        match resp.status().as_u16() {
            200 | 204 => Ok(()),
            403 => Err(VaultError::Forbidden),
            s => {
                let text = resp.text().await.unwrap_or_default();
                Err(VaultError::Parse(format!(
                    "put folder defaults failed ({}): {}",
                    s, text
                )))
            }
        }
    }

    /// Remove a folder's `.defaults`. Absent is fine.
    pub async fn delete_folder_defaults(
        &self,
        scope: &str,
        folder: &str,
    ) -> Result<(), VaultError> {
        validate_path(folder)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = self.metadata_path(&scope_prefix, &format!("{}/{}", folder, ".defaults"));
        let resp = self.request(reqwest::Method::DELETE, &path, None).await?;
        match resp.status().as_u16() {
            200 | 204 | 404 => Ok(()),
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!(
                "delete folder defaults failed ({})",
                s
            ))),
        }
    }

    /// Remove a folder's `.config`. Absent is fine.
    pub async fn delete_folder_config(&self, scope: &str, folder: &str) -> Result<(), VaultError> {
        validate_path(folder)?;
        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let path = self.metadata_path(&scope_prefix, &format!("{}/{}", folder, ".config"));
        let resp = self.request(reqwest::Method::DELETE, &path, None).await?;
        match resp.status().as_u16() {
            200 | 204 | 404 => Ok(()),
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!(
                "delete folder config failed ({})",
                s
            ))),
        }
    }

    /// The defaults that apply to entries in `folder`: see
    /// `resolve_effective_defaults` for the walk and where it stops.
    pub async fn effective_folder_defaults(
        &self,
        scope: &str,
        folder: &str,
    ) -> Result<Option<FolderDefaults>, VaultError> {
        validate_path(folder)?;
        resolve_effective_defaults(self, scope, folder).await
    }

    /// Delete an entire folder and its subtree (all entries + .config at every
    /// level). Pre-v1.6.0 this only cleared the top folder, which silently
    /// left subfolder keys in Vault; post-subfolders the UI would then refresh
    /// and show the folder still populated with its subtree, so delete
    /// appeared to silently fail. This now walks the whole subtree iteratively.
    ///
    /// Returns (subfolder_count, entry_count) for audit/UI feedback. Subfolder
    /// count excludes the folder itself (i.e. 0 for a leaf).
    pub async fn delete_folder(
        &self,
        scope: &str,
        folder: &str,
    ) -> Result<(usize, usize), VaultError> {
        validate_path(folder)?;

        // BFS-collect every folder path in the subtree (including the root).
        let mut queue: Vec<String> = vec![folder.to_string()];
        let mut i = 0;
        while i < queue.len() {
            let current = queue[i].clone();
            if let Ok(subs) = self.list_subfolders(scope, &current).await {
                for sub in subs {
                    let sub_path = sub
                        .path
                        .unwrap_or_else(|| format!("{}/{}", current, sub.name));
                    queue.push(sub_path);
                }
            }
            i += 1;
        }

        let scope_prefix = self.resolve_scope_prefix(scope)?;
        let mut entry_count = 0usize;
        for path in &queue {
            let entries = self.list_entries(scope, path).await.unwrap_or_default();
            for entry in entries {
                let _ = self.delete_entry(scope, path, &entry).await;
                entry_count += 1;
            }
            for sentinel in [".config", ".defaults"] {
                let sentinel_path =
                    self.metadata_path(&scope_prefix, &format!("{}/{}", path, sentinel));
                let _ = self
                    .request(reqwest::Method::DELETE, &sentinel_path, None)
                    .await;
            }
        }

        let subfolder_count = queue.len().saturating_sub(1);
        Ok((subfolder_count, entry_count))
    }

    // ── Generic KV v2 read ──

    /// Read a single field from an arbitrary KV v2 path (relative to base_path).
    /// Used for reading non-address-book secrets like the LUKS encryption key.
    pub async fn read_kv_field(&self, kv_path: &str, field: &str) -> Result<String, VaultError> {
        let path = format!("/v1/{}/data/{}", self.mount, kv_path);
        let resp = self.request(reqwest::Method::GET, &path, None).await?;

        match resp.status().as_u16() {
            200 => {
                let json: serde_json::Value = resp.json().await?;
                json["data"]["data"][field]
                    .as_str()
                    .map(|s| s.to_string())
                    .ok_or_else(|| {
                        VaultError::Parse(format!("field '{}' not found in secret", field))
                    })
            }
            404 => Err(VaultError::NotFound),
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!("unexpected status {}", s))),
        }
    }

    // ── Internal helpers ──

    /// Resolve "shared" or "instance" scope label to the actual Vault path prefix.
    fn resolve_scope_prefix(&self, scope: &str) -> Result<String, VaultError> {
        match scope {
            "shared" => Ok("shared".to_string()),
            "instance" => match &self.instance_name {
                Some(name) => Ok(format!("instance/{}", name)),
                None => Err(VaultError::BadName("no instance_name configured".into())),
            },
            _ => Err(VaultError::BadName(format!("invalid scope: {}", scope))),
        }
    }

    /// Perform a LIST operation on a Vault path. Returns the keys array.
    async fn kv_list(&self, path: &str) -> Result<Vec<String>, VaultError> {
        // Vault LIST is a GET with ?list=true (also works with HTTP method LIST,
        // but ?list=true is more portable across HTTP clients).
        let path = format!("{}?list=true", path);
        let resp = self.request(reqwest::Method::GET, &path, None).await?;

        match resp.status().as_u16() {
            200 => {
                let json: serde_json::Value = resp.json().await?;
                let keys = json["data"]["keys"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(keys)
            }
            404 => Err(VaultError::NotFound),
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!("list failed ({})", s))),
        }
    }

    // ── User credential variables ──
    //
    // Keyed by `user_key(email)`; `VaultBackends` in api.rs decides which key
    // a user reads and when the legacy key's data may be taken over.

    /// Read credential variables by users key, or `None` when nothing is
    /// stored there (as opposed to an empty set the user saved).
    pub async fn get_user_credentials_opt(
        &self,
        key: &str,
    ) -> Result<Option<HashMap<String, String>>, VaultError> {
        let path = format!("/v1/{}/data/{}/users/{}", self.mount, self.base_path, key);
        let resp = self.request(reqwest::Method::GET, &path, None).await?;

        match resp.status().as_u16() {
            200 => {
                let json: serde_json::Value = resp.json().await?;
                let data = &json["data"]["data"];
                let map = data
                    .as_object()
                    .map(|obj| {
                        obj.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Some(map))
            }
            404 => Ok(None), // No credentials stored yet
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!(
                "get user credentials failed ({})",
                s
            ))),
        }
    }

    /// Read credential variables by the raw users key, empty when none are
    /// stored. Used by `vault-migrate` (which enumerates raw keys).
    pub async fn get_user_credentials_by_key(
        &self,
        key: &str,
    ) -> Result<HashMap<String, String>, VaultError> {
        Ok(self
            .get_user_credentials_opt(key)
            .await?
            .unwrap_or_default())
    }

    /// Write credential variables by the raw users key (full replace).
    pub async fn put_user_credentials_by_key(
        &self,
        key: &str,
        creds: &HashMap<String, String>,
    ) -> Result<(), VaultError> {
        self.write_user_credentials(key, creds, false)
            .await
            .map(|_| ())
    }

    /// Write credential variables only if nothing is stored under `key` yet
    /// (KV v2 check-and-set 0). `Ok(false)` when something already is.
    pub async fn put_user_credentials_if_absent(
        &self,
        key: &str,
        creds: &HashMap<String, String>,
    ) -> Result<bool, VaultError> {
        self.write_user_credentials(key, creds, true).await
    }

    async fn write_user_credentials(
        &self,
        key: &str,
        creds: &HashMap<String, String>,
        only_if_absent: bool,
    ) -> Result<bool, VaultError> {
        let path = format!("/v1/{}/data/{}/users/{}", self.mount, self.base_path, key);
        let body = if only_if_absent {
            serde_json::json!({ "options": { "cas": 0 }, "data": creds })
        } else {
            serde_json::json!({ "data": creds })
        };
        let resp = self
            .request(reqwest::Method::POST, &path, Some(&body))
            .await?;

        match resp.status().as_u16() {
            200 | 204 => Ok(true),
            403 => Err(VaultError::Forbidden),
            s => {
                let text = resp.text().await.unwrap_or_default();
                if only_if_absent && s == 400 && text.contains("check-and-set") {
                    return Ok(false);
                }
                Err(VaultError::Parse(format!(
                    "put user credentials failed ({}): {}",
                    s, text
                )))
            }
        }
    }

    /// List the raw key names under `<base_path>/users/` (each a sanitised
    /// email). Empty when no credentials have been stored yet.
    pub async fn list_user_keys(&self) -> Result<Vec<String>, VaultError> {
        let path = format!("/v1/{}/metadata/{}/users/", self.mount, self.base_path);
        match self.kv_list(&path).await {
            Ok(keys) => Ok(keys.into_iter().filter(|k| !k.ends_with('/')).collect()),
            Err(VaultError::NotFound) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// Delete the credential variables stored under a users key (every
    /// version, through the metadata endpoint). Nothing stored is not an error.
    pub async fn delete_user_credentials_by_key(&self, key: &str) -> Result<(), VaultError> {
        let path = format!(
            "/v1/{}/metadata/{}/users/{}",
            self.mount, self.base_path, key
        );
        let resp = self.request(reqwest::Method::DELETE, &path, None).await?;

        match resp.status().as_u16() {
            200 | 204 => Ok(()),
            404 => Ok(()), // Already gone
            403 => Err(VaultError::Forbidden),
            s => Err(VaultError::Parse(format!(
                "delete user credentials failed ({})",
                s
            ))),
        }
    }
}

/// Build a reqwest HTTP client from a VaultConfig (extracted for testability).
fn build_vault_http_client(config: &VaultConfig) -> Result<reqwest::Client, VaultError> {
    let needs_custom_tls =
        config.client_cert.is_some() || config.ca_cert.is_some() || config.tls_skip_verify;

    if !needs_custom_tls {
        // Simple path: no custom TLS config needed
        return reqwest::Client::builder()
            .build()
            .map_err(|e| VaultError::Auth(format!("failed to create HTTP client: {}", e)));
    }

    // Build a rustls ClientConfig directly — this bypasses reqwest::Identity::from_pem()
    // which can fail with the rustls backend for valid PKCS#8 keys from OpenBao/Vault PKI.
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // Custom CA certificate for private/self-signed CAs
    if let Some(ref ca_path) = config.ca_cert {
        let ca_pem = std::fs::read(ca_path)
            .map_err(|e| VaultError::Auth(format!("failed to read CA cert {}: {}", ca_path, e)))?;
        let ca_certs: Vec<_> = rustls_pemfile::certs(&mut ca_pem.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| VaultError::Auth(format!("failed to parse CA cert {}: {}", ca_path, e)))?;
        if ca_certs.is_empty() {
            return Err(VaultError::Auth(format!(
                "no certificates found in CA file {}",
                ca_path
            )));
        }
        for cert in &ca_certs {
            root_store.add(cert.clone()).map_err(|e| {
                VaultError::Auth(format!("failed to add CA cert to root store: {}", e))
            })?;
        }
        tracing::info!(
            "Vault TLS: added {} CA certificate(s) from {}",
            ca_certs.len(),
            ca_path
        );
    }

    let tls_config = if let Some(ref cert_path) = config.client_cert {
        // mTLS: parse client cert chain + private key, build rustls config directly
        let key_path = config.client_key.as_deref().ok_or_else(|| {
            VaultError::Auth(
                "client_cert is set but client_key is missing in [vault] config".into(),
            )
        })?;
        let cert_pem = std::fs::read(cert_path).map_err(|e| {
            VaultError::Auth(format!("failed to read client cert {}: {}", cert_path, e))
        })?;
        let key_pem = std::fs::read(key_path).map_err(|e| {
            VaultError::Auth(format!("failed to read client key {}: {}", key_path, e))
        })?;

        let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                VaultError::Auth(format!(
                    "failed to parse certificates from {}: {}",
                    cert_path, e
                ))
            })?;
        if certs.is_empty() {
            return Err(VaultError::Auth(format!(
                "no certificates found in {}",
                cert_path
            )));
        }
        tracing::info!(
            "Vault TLS: parsed {} certificate(s) from {}",
            certs.len(),
            cert_path
        );

        let private_key = rustls_pemfile::private_key(&mut key_pem.as_slice())
            .map_err(|e| {
                VaultError::Auth(format!(
                    "failed to parse private key from {}: {} \
                     (expected PEM: BEGIN PRIVATE KEY, BEGIN RSA PRIVATE KEY, or BEGIN EC PRIVATE KEY)",
                    key_path, e
                ))
            })?
            .ok_or_else(|| {
                VaultError::Auth(format!(
                    "no private key found in {} \
                     (expected PEM: BEGIN PRIVATE KEY, BEGIN RSA PRIVATE KEY, or BEGIN EC PRIVATE KEY)",
                    key_path
                ))
            })?;
        tracing::info!(
            "Vault TLS: parsed private key from {} ({} bytes DER)",
            key_path,
            private_key.secret_der().len()
        );

        let builder = if config.tls_skip_verify {
            tls_client_builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier))
        } else {
            tls_client_builder().with_root_certificates(root_store)
        };

        builder
            .with_client_auth_cert(certs, private_key)
            .map_err(|e| {
                VaultError::Auth(format!(
                    "failed to build mTLS config with {} + {}: {}",
                    cert_path, key_path, e
                ))
            })?
    } else {
        // CA cert only (no mTLS) or tls_skip_verify
        if config.tls_skip_verify {
            tls_client_builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier))
                .with_no_client_auth()
        } else {
            tls_client_builder()
                .with_root_certificates(root_store)
                .with_no_client_auth()
        }
    };

    reqwest::Client::builder()
        .use_preconfigured_tls(tls_config)
        .build()
        .map_err(|e| VaultError::Auth(format!("failed to create HTTP client: {}", e)))
}

/// Certificate verifier that accepts all server certificates (for tls_skip_verify).
#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A rustls client config builder on the aws-lc-rs provider (post-quantum key
/// exchange preferred), TLS 1.2 and 1.3. Named explicitly rather than taken
/// from the process default, which rustls 0.23.49 deprecates.
pub fn tls_client_builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs supports TLS 1.2 and 1.3")
}

/// Validate that a folder or entry name is safe (alphanumeric, hyphens, underscores, dots — no path traversal).
fn validate_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty() || name.len() > 64 {
        return Err(VaultError::BadName("name must be 1-64 characters".into()));
    }
    if name == ".config" || name == ".defaults" || name == "." || name == ".." {
        return Err(VaultError::BadName("reserved name".into()));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(VaultError::BadName(
            "name cannot contain path separators".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(VaultError::BadName(
            "name must be alphanumeric, hyphens, underscores, or dots".into(),
        ));
    }
    Ok(())
}

/// Validate a folder path that may contain subfolders (e.g. "Clients/Acme/Servers").
/// Each segment is validated with the same rules as `validate_name`.
/// Empty segments, trailing slashes, and leading slashes are rejected.
pub(crate) fn validate_path(path: &str) -> Result<(), VaultError> {
    if path.is_empty() {
        return Err(VaultError::BadName("path cannot be empty".into()));
    }
    if path.len() > 256 {
        return Err(VaultError::BadName("path too long (max 256 chars)".into()));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(VaultError::BadName(
            "path cannot start or end with /".into(),
        ));
    }
    if path.contains("//") {
        return Err(VaultError::BadName(
            "path cannot contain empty segments".into(),
        ));
    }
    for segment in path.split('/') {
        validate_name(segment)?;
    }
    Ok(())
}

/// The key, under `<base_path>/users/`, of the secret holding a user's
/// credential variables, before the users table has its say
/// (`api::user_credential_key` gives some plain emails the escaped form).
/// `email` is the email rustguac stores for the user (`users.email`), which
/// is what every signed-in identity carries, so a user always maps to the
/// same key. Case is kept, as Vault paths are case sensitive and the stored
/// email never changes.
///
/// There are two forms, each injective over all emails:
///
/// * Plain. An email `local@domain` with exactly one `@`, where `local` and
///   `domain` are non-empty and use only `[A-Za-z0-9.-]`, keeps the key it
///   always had, `local_at_domain` (see [`legacy_user_key`]), so existing
///   data needs no migration. Over that set the key is injective: neither
///   part contains `_`, so the only `_` in the key are the two around the
///   `at` that replaced the `@`, and splitting at the first `_` gives back
///   `local` and `domain`.
/// * Escaped ([`escaped_user_key`]). Every other email becomes `~` followed
///   by the email with each byte outside `[A-Za-z0-9.-]` written as `_` and
///   two lowercase hex digits. `_` only ever starts an escape (a literal `_`
///   is `_5f`), so the key decodes back to exactly one email.
///
/// An escaped key never equals a plain key, nor any key the old scheme could
/// produce for any email: [`legacy_user_key`] only emits `[A-Za-z0-9._-]`,
/// and every escaped key starts with `~`. So a key in either form belongs to
/// one email, whichever form each email gets.
///
/// What this does not settle by itself: a plain key is also some other
/// emails' old key. Data a user whose key changed left under that old key
/// is reached by a plain email that gets it as its own key. The users table
/// covers users there at the move (their old keys are reserved and their
/// data is moved off them, see `api::user_credential_key` and
/// `VaultBackends::read_user_credentials`); data left by users deleted
/// before the move is not covered.
pub fn user_key(email: &str) -> String {
    if is_plain_email(email) {
        return legacy_user_key(email);
    }
    escaped_user_key(email)
}

/// The escaped form of [`user_key`], for any email.
pub fn escaped_user_key(email: &str) -> String {
    let mut key = String::with_capacity(email.len() * 3 + 1);
    key.push('~');
    for b in email.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' {
            key.push(b as char);
        } else {
            key.push_str(&format!("_{:02x}", b));
        }
    }
    key
}

/// `local@domain`, one `@`, both parts non-empty and only `[A-Za-z0-9.-]`.
fn is_plain_email(email: &str) -> bool {
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    };
    match email.split_once('@') {
        Some((local, domain)) => plain(local) && plain(domain),
        None => false,
    }
}

/// The key every user's credential variables were first stored under: `@`
/// becomes `_at_` and every character outside `[a-zA-Z0-9._-]` is dropped.
/// Not injective (`bob+x@d` and `bobx@d` share a key), so it is only still
/// used for plain emails (see [`user_key`]) and, for everyone else, as the
/// place their data is taken over from once (`VaultBackends`).
pub fn legacy_user_key(email: &str) -> String {
    email
        .replace('@', "_at_")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect()
}

/// Check if a string is a credential variable reference (starts with `$`).
pub fn is_credential_variable(s: &str) -> bool {
    s.starts_with('$')
        && s.len() > 1
        && s[1..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Extract the variable name from a `$variable` reference.
fn variable_name(s: &str) -> Option<&str> {
    if is_credential_variable(s) {
        Some(&s[1..])
    } else {
        None
    }
}

/// Collect all credential variable names referenced by an address book entry.
pub fn entry_credential_variables(entry: &AddressBookEntry) -> Vec<String> {
    [
        &entry.username,
        &entry.password,
        &entry.domain,
        &entry.gateway_username,
        &entry.gateway_password,
        &entry.gateway_domain,
        &entry.load_balance_info,
        &entry.private_key,
    ]
    .iter()
    .filter_map(|field| field.as_deref())
    .filter_map(variable_name)
    .map(|s| s.to_string())
    .collect()
}

/// Resolve credential variable references in an address book entry.
/// Returns the entry with `$var` fields substituted from the user's credential map.
/// Fields that are not variable references are left unchanged.
/// Returns `Err(vec_of_missing_var_names)` if any referenced variables are missing.
pub fn resolve_credential_variables(
    entry: &AddressBookEntry,
    user_creds: &HashMap<String, String>,
) -> Result<AddressBookEntry, Vec<String>> {
    let mut resolved = entry.clone();
    let mut missing = Vec::new();

    fn resolve_field(
        field: &mut Option<String>,
        creds: &HashMap<String, String>,
        missing: &mut Vec<String>,
    ) {
        if let Some(ref val) = field {
            if let Some(name) = variable_name(val) {
                if let Some(resolved_val) = creds.get(name) {
                    *field = Some(resolved_val.clone());
                } else {
                    missing.push(name.to_string());
                }
            }
        }
    }

    resolve_field(&mut resolved.username, user_creds, &mut missing);
    resolve_field(&mut resolved.password, user_creds, &mut missing);
    resolve_field(&mut resolved.domain, user_creds, &mut missing);
    resolve_field(&mut resolved.gateway_username, user_creds, &mut missing);
    resolve_field(&mut resolved.gateway_password, user_creds, &mut missing);
    resolve_field(&mut resolved.gateway_domain, user_creds, &mut missing);
    resolve_field(&mut resolved.load_balance_info, user_creds, &mut missing);
    resolve_field(&mut resolved.private_key, user_creds, &mut missing);
    // The VDI account fields are never filled from the caller's variables:
    // the account name picks the container and the home directory under
    // home_base, so any operator could have named another user's account,
    // or root (audit 2027-01, P15). A `$var` left in them is refused when
    // the session is made.

    if missing.is_empty() {
        Ok(resolved)
    } else {
        Err(missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every TLS connection rustguac makes or serves prefers the post-quantum
    /// hybrid X25519MLKEM768 (rustls `prefer-post-quantum`), see
    /// docs/security.md, "Post-quantum key exchange".
    #[test]
    fn tls_prefers_post_quantum_key_exchange() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        let config = tls_client_builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn folder_config_display_name_is_optional_in_storage() {
        // A config written before display names existed must still load, and
        // a folder without one must be stored exactly as before, so existing
        // Vault .config documents are untouched by the feature.
        let legacy: FolderConfig =
            serde_json::from_str(r#"{"allowed_groups":["ops"],"description":"Acme"}"#).unwrap();
        assert_eq!(legacy.display_name, "");
        let stored = serde_json::to_value(&legacy).unwrap();
        assert!(
            stored.get("display_name").is_none(),
            "an empty display name is omitted from the stored config"
        );

        let mut named = legacy.clone();
        named.display_name = "Dani & Fiori's Gourmet Pizzeria".to_string();
        let stored = serde_json::to_value(&named).unwrap();
        assert_eq!(
            stored["display_name"],
            serde_json::json!("Dani & Fiori's Gourmet Pizzeria")
        );
        let back: FolderConfig = serde_json::from_value(stored).unwrap();
        assert_eq!(back.display_name, named.display_name);
        assert_eq!(back.description, "Acme");
    }

    fn cfg(groups: &[&str], users: &[&str]) -> FolderConfig {
        FolderConfig {
            allowed_groups: groups.iter().map(|s| s.to_string()).collect(),
            allowed_users: users.iter().map(|s| s.to_string()).collect(),
            description: String::new(),
            display_name: String::new(),
            inherit_from_parent: false,
        }
    }

    fn who<'a>(email: Option<&'a str>, groups: &'a [String]) -> FolderSubject<'a> {
        FolderSubject { email, groups }
    }

    #[test]
    fn folder_grants_by_group_or_user() {
        let ops = vec!["ops".to_string()];
        let none: Vec<String> = vec![];
        let c = cfg(&["ops"], &["jsmith@example.com"]);
        assert!(c.grants(who(Some("someone@example.com"), &ops)), "group");
        assert!(c.grants(who(Some("jsmith@example.com"), &none)), "user");
        assert!(
            c.grants(who(Some("JSmith@Example.COM"), &none)),
            "case-insensitive"
        );
        assert!(!c.grants(who(Some("other@example.com"), &none)));
    }

    #[test]
    fn folder_user_grant_needs_a_real_email() {
        let none: Vec<String> = vec![];
        let c = cfg(&[], &["jsmith@example.com"]);
        assert!(!c.grants(who(None, &none)), "no identity email");
        assert!(!c.grants(who(Some(""), &none)), "empty email");
        // An empty or blank entry in the list must not match a blank email.
        let blank = cfg(&[], &["", "  "]);
        assert!(!blank.grants(who(Some(" "), &none)));
    }

    #[test]
    fn empty_folder_config_grants_nobody() {
        let ops = vec!["ops".to_string()];
        assert!(!cfg(&[], &[]).grants(who(Some("jsmith@example.com"), &ops)));
    }

    /// Configs written before allowed_users existed still load, and a config
    /// with no users is stored exactly as before.
    #[test]
    fn folder_config_allowed_users_is_backward_compatible() {
        let old: FolderConfig =
            serde_json::from_str(r#"{"allowed_groups":["ops"],"description":"x"}"#).unwrap();
        assert!(old.allowed_users.is_empty());
        let json = serde_json::to_value(cfg(&["ops"], &[])).unwrap();
        assert!(json.get("allowed_users").is_none(), "{json}");
        let json = serde_json::to_value(cfg(&[], &["a@b.c"])).unwrap();
        assert_eq!(json["allowed_users"][0], "a@b.c");
    }

    /// JWT login from a token file on the `workload-jwt` mount.
    fn jwt_file_auth(path: &std::path::Path) -> crate::config::VaultJwtAuth {
        crate::config::VaultJwtAuth {
            mount: "workload-jwt".into(),
            role: "rustguac".into(),
            path: Some(path.to_str().unwrap().into()),
            token_command: None,
            token_command_timeout_secs: 10,
        }
    }

    #[test]
    fn jwt_auth_settings_are_checked() {
        let mut j = jwt_file_auth(std::path::Path::new("/run/token"));
        assert!(j.validate().is_ok());
        // The mount goes into the login URL: plain segments only.
        for mount in ["auth-k8s/jwt", "jwt", "nomad.workloads"] {
            j.mount = mount.into();
            assert!(j.validate().is_ok(), "{mount}");
        }
        for mount in [
            "",
            "../sys",
            "jwt/../../sys",
            "a//b",
            "/jwt",
            "jwt/",
            "j?x=1",
            "j wt",
        ] {
            j.mount = mount.into();
            assert!(j.validate().is_err(), "{mount:?} should be refused");
        }
        j.mount = "jwt".into();
        // Exactly one source for the token.
        j.token_command = Some(vec!["true".into()]);
        assert!(j.validate().is_err(), "path and token_command together");
        j.path = None;
        assert!(j.validate().is_ok());
        j.token_command = None;
        assert!(j.validate().is_err(), "neither");
        j.token_command = Some(vec![]);
        assert!(j.validate().is_err(), "an empty command");
    }

    fn jwt_command_auth(argv: &[&str], timeout: u64) -> crate::config::VaultJwtAuth {
        crate::config::VaultJwtAuth {
            mount: "workload-jwt".into(),
            role: "rustguac".into(),
            path: None,
            token_command: Some(argv.iter().map(|a| a.to_string()).collect()),
            token_command_timeout_secs: timeout,
        }
    }

    #[tokio::test]
    async fn jwt_token_command_runs_at_every_login() {
        // A cloud metadata service or SPIRE hands out a fresh token each
        // time; the command is run again at every login, never cached.
        let file = std::env::temp_dir().join(format!("rustguac-jwtcmd-{}", uuid::Uuid::new_v4()));
        tokio::fs::write(&file, "token-one\n").await.unwrap();
        let cfg = jwt_command_auth(&["cat", file.to_str().unwrap()], 10);
        assert_eq!(fetch_workload_jwt(&cfg).await.unwrap(), "token-one");
        tokio::fs::write(&file, "token-two").await.unwrap();
        assert_eq!(fetch_workload_jwt(&cfg).await.unwrap(), "token-two");
        tokio::fs::remove_file(&file).await.unwrap();
    }

    #[tokio::test]
    async fn jwt_token_command_failures_refuse_without_leaking_output() {
        // Whatever the command printed may be (part of) a token: it never
        // appears in the error.
        let failing = jwt_command_auth(&["sh", "-c", "echo secret-jwt-material; exit 3"], 10);
        let e = fetch_workload_jwt(&failing).await.unwrap_err().to_string();
        assert!(!e.contains("secret-jwt-material"), "{e}");
        assert!(e.contains("failed"), "{e}");

        let hanging = jwt_command_auth(&["sleep", "30"], 1);
        let started = std::time::Instant::now();
        let e = fetch_workload_jwt(&hanging).await.unwrap_err().to_string();
        assert!(e.contains("did not finish"), "{e}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));

        let empty = jwt_command_auth(&["true"], 10);
        assert!(fetch_workload_jwt(&empty).await.is_err());

        let missing = jwt_command_auth(&["/nonexistent/rustguac-token-helper"], 10);
        let e = fetch_workload_jwt(&missing).await.unwrap_err().to_string();
        assert!(e.contains("could not run"), "{e}");
    }

    #[tokio::test]
    async fn workload_jwt_login_rereads_rotation_and_never_falls_back() {
        use axum::{routing::post, Json, Router};
        let calls = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let recorded = calls.clone();
        let app = Router::new().route("/v1/auth/workload-jwt/login", post(
            move |Json(body): Json<serde_json::Value>| {
                let recorded = recorded.clone();
                async move {
                    recorded.lock().await.push(body);
                    Json(serde_json::json!({"auth":{"client_token":"synthetic-session","lease_duration":300}}))
                }
            }
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let path = std::env::temp_dir().join(format!("rustguac-jwt-{}", uuid::Uuid::new_v4()));
        tokio::fs::write(&path, "synthetic-jwt-one\n")
            .await
            .unwrap();
        let mut config = base_config();
        config.addr = format!("http://{addr}");
        config.jwt_auth = Some(jwt_file_auth(&path));
        assert_eq!(
            config
                .login_secret("RUSTGUAC_TEST_ABSENT_SECRET_ID")
                .unwrap(),
            ""
        );
        let client = VaultClient::new(&config, "").await.unwrap();
        tokio::fs::write(&path, "synthetic-jwt-two\n")
            .await
            .unwrap();
        client.login().await.unwrap();
        assert_eq!(
            *calls.lock().await,
            vec![
                serde_json::json!({"role":"rustguac","jwt":"synthetic-jwt-one"}),
                serde_json::json!({"role":"rustguac","jwt":"synthetic-jwt-two"}),
            ]
        );
        tokio::fs::write(&path, "\n").await.unwrap();
        assert!(client.login().await.is_err());
        tokio::fs::remove_file(path).await.unwrap();
        assert!(client.login().await.is_err());
        assert_eq!(calls.lock().await.len(), 2);
        server.abort();
    }

    #[tokio::test]
    async fn workload_jwt_denial_does_not_fall_back_or_expose_response_body() {
        use axum::{http::StatusCode, routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let approle_calls = Arc::new(AtomicUsize::new(0));
        let recorded = approle_calls.clone();
        let app = Router::new()
            .route("/v1/auth/workload-jwt/login", post(|| async {
                (StatusCode::FORBIDDEN, "synthetic-jwt-do-not-log")
            }))
            .route("/v1/auth/approle/login", post(move || {
                recorded.fetch_add(1, Ordering::SeqCst);
                async {
                    Json(serde_json::json!({"auth":{"client_token":"legacy-session","lease_duration":300}}))
                }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let path = std::env::temp_dir().join(format!("rustguac-jwt-{}", uuid::Uuid::new_v4()));
        tokio::fs::write(&path, "synthetic-jwt-do-not-log")
            .await
            .unwrap();
        let mut config = base_config();
        config.addr = format!("http://{addr}");
        config.jwt_auth = Some(jwt_file_auth(&path));
        let error = match VaultClient::new(&config, "legacy-secret").await {
            Err(error) => error,
            Ok(_) => panic!("JWT denial must fail closed"),
        };
        assert!(!error.to_string().contains("synthetic-jwt-do-not-log"));
        assert_eq!(approle_calls.load(Ordering::SeqCst), 0);
        tokio::fs::remove_file(path).await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn workload_jwt_request_reauthenticates_with_rotated_file_after_forbidden() {
        use axum::{
            http::{HeaderMap, StatusCode},
            routing::{get, post},
            Json, Router,
        };
        let calls = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let recorded = calls.clone();
        let app = Router::new()
            .route(
                "/v1/auth/workload-jwt/login",
                post(move |Json(body): Json<serde_json::Value>| {
                    let recorded = recorded.clone();
                    async move {
                        let token = if body["jwt"] == "jwt-two" {
                            "session-two"
                        } else {
                            "session-one"
                        };
                        recorded.lock().await.push(body);
                        Json(
                            serde_json::json!({"auth":{"client_token":token,"lease_duration":300}}),
                        )
                    }
                }),
            )
            .route(
                "/v1/secret/data/test",
                get(|headers: HeaderMap| async move {
                    if headers
                        .get("X-Vault-Token")
                        .and_then(|value| value.to_str().ok())
                        == Some("session-two")
                    {
                        StatusCode::OK
                    } else {
                        StatusCode::FORBIDDEN
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let path = std::env::temp_dir().join(format!("rustguac-jwt-{}", uuid::Uuid::new_v4()));
        tokio::fs::write(&path, "jwt-one").await.unwrap();
        let mut config = base_config();
        config.addr = format!("http://{addr}");
        config.jwt_auth = Some(jwt_file_auth(&path));
        let client = VaultClient::new(&config, "").await.unwrap();
        tokio::fs::write(&path, "jwt-two").await.unwrap();
        let response = client
            .request(reqwest::Method::GET, "/v1/secret/data/test", None)
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            *calls.lock().await,
            vec![
                serde_json::json!({"role":"rustguac","jwt":"jwt-one"}),
                serde_json::json!({"role":"rustguac","jwt":"jwt-two"}),
            ]
        );
        tokio::fs::remove_file(path).await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn workload_jwt_changes_preserve_approle_login_and_namespace_header() {
        use axum::{http::HeaderMap, routing::post, Json, Router};
        let calls = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let recorded = calls.clone();
        let app = Router::new().route("/v1/auth/approle/login", post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
            let recorded = recorded.clone();
            async move {
                assert_eq!(headers.get("X-Vault-Namespace").unwrap(), "example-ns");
                recorded.lock().await.push(body);
                Json(serde_json::json!({"auth":{"client_token":"legacy-session","lease_duration":300}}))
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut config = base_config();
        config.addr = format!("http://{addr}");
        config.namespace = Some("example-ns".into());
        VaultClient::new(&config, "legacy-secret").await.unwrap();
        assert_eq!(
            *calls.lock().await,
            vec![serde_json::json!({"role_id":"test-role-id","secret_id":"legacy-secret"})]
        );
        server.abort();
    }

    #[tokio::test]
    async fn token_file_startup_rejects_invalid_identity_and_recovers_after_rotation() {
        use axum::{
            http::{HeaderMap, StatusCode},
            routing::get,
            Router,
        };
        let calls = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let recorded = calls.clone();
        let app = Router::new().route(
            "/v1/auth/token/lookup-self",
            get(move |headers: HeaderMap| {
                let recorded = recorded.clone();
                async move {
                    assert_eq!(headers["X-Vault-Namespace"], "example-ns");
                    let token = headers["X-Vault-Token"].to_str().unwrap().to_string();
                    recorded.lock().await.push(token.clone());
                    if token == "valid-agent-token" {
                        StatusCode::OK
                    } else {
                        StatusCode::FORBIDDEN
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let path = std::env::temp_dir().join(format!("rustguac-lookup-{}", uuid::Uuid::new_v4()));
        let mut config = base_config();
        config.addr = format!("http://{addr}");
        config.role_id.clear();
        config.token_file = Some(path.clone());
        config.namespace = Some("example-ns".into());
        for token in ["expired-agent-token", "garbage-token"] {
            tokio::fs::write(&path, token).await.unwrap();
            let error = match VaultClient::new(&config, "").await {
                Ok(_) => panic!("invalid external token accepted"),
                Err(error) => error.to_string(),
            };
            assert!(error.contains("lookup-self"));
            assert!(!error.contains(token));
        }
        let next = path.with_extension("next");
        tokio::fs::write(&next, "valid-agent-token").await.unwrap();
        tokio::fs::rename(next, &path).await.unwrap();
        let client = VaultClient::new(&config, "").await.unwrap();
        assert!(client.token.read().await.is_empty());
        assert_eq!(
            *calls.lock().await,
            vec!["expired-agent-token", "garbage-token", "valid-agent-token"]
        );
        tokio::fs::remove_file(path).await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn agent_token_file_refuses_invalid_or_missing_material_without_leaking_it() {
        let path = std::env::temp_dir().join(format!("rustguac-agent-{}", uuid::Uuid::new_v4()));
        let error = read_token_file(&path).await.unwrap_err().to_string();
        assert!(error.contains(path.to_str().unwrap()));
        for invalid in [
            Vec::new(),
            b" \n\t".to_vec(),
            b"synthetic-secret\0".to_vec(),
            b"synthetic-secret\x7f".to_vec(),
            "synthetic-secret\u{e9}".as_bytes().to_vec(),
            b"synthetic-secret with spaces".to_vec(),
            vec![b'x'; 65537],
            vec![255],
        ] {
            tokio::fs::write(&path, invalid).await.unwrap();
            let error = read_token_file(&path).await.unwrap_err().to_string();
            assert!(!error.contains("synthetic-secret"));
        }
        tokio::fs::write(&path, vec![b'x'; 65536]).await.unwrap();
        assert_eq!(read_token_file(&path).await.unwrap().len(), 65536);
        tokio::fs::remove_file(path).await.unwrap();
    }

    #[test]
    fn agent_token_file_is_exclusive_and_needs_no_secret_id_environment() {
        let mut config = base_config();
        config.token_file = Some("/run/agent/token".into());
        assert!(config.login_secret("RUSTGUAC_ABSENT_TEST_SECRET").is_err());
        config.role_id.clear();
        assert_eq!(
            config.login_secret("RUSTGUAC_ABSENT_TEST_SECRET").unwrap(),
            ""
        );
        config.jwt_auth = Some(jwt_file_auth(std::path::Path::new("/run/jwt")));
        assert!(config.login_secret("RUSTGUAC_ABSENT_TEST_SECRET").is_err());
        config.jwt_auth = None;
        config.token_file = Some("".into());
        assert!(config.login_secret("RUSTGUAC_ABSENT_TEST_SECRET").is_err());
    }

    #[tokio::test]
    async fn token_file_forbidden_retries_only_once_and_only_after_rotation() {
        use axum::{
            extract::Request,
            http::StatusCode,
            routing::{any, get},
            Router,
        };
        for (replace, reject_new) in [(false, false), (true, false), (true, true)] {
            let path =
                std::env::temp_dir().join(format!("rustguac-token-{}", uuid::Uuid::new_v4()));
            tokio::fs::write(&path, "old-token").await.unwrap();
            let calls = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
            let recorded = calls.clone();
            let sink = path.clone();
            let app = Router::new()
                .route(
                    "/v1/auth/token/lookup-self",
                    get(|| async { StatusCode::OK }),
                )
                .fallback(any(move |request: Request| {
                    let recorded = recorded.clone();
                    let sink = sink.clone();
                    async move {
                        assert_eq!(request.uri().path(), "/v1/check");
                        assert_eq!(request.headers()["X-Vault-Namespace"], "example-ns");
                        let token = request.headers()["X-Vault-Token"]
                            .to_str()
                            .unwrap()
                            .to_string();
                        recorded.lock().await.push(token.clone());
                        if token == "old-token" {
                            if replace {
                                let next = sink.with_extension("next");
                                tokio::fs::write(&next, "new-token").await.unwrap();
                                tokio::fs::rename(next, sink).await.unwrap();
                            }
                            StatusCode::FORBIDDEN
                        } else if reject_new {
                            StatusCode::FORBIDDEN
                        } else {
                            StatusCode::OK
                        }
                    }
                }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let mut config = base_config();
            config.addr = format!("http://{addr}");
            config.role_id.clear();
            config.token_file = Some(path.clone());
            config.namespace = Some("example-ns".into());
            let client = VaultClient::new(&config, "").await.unwrap();
            let response = client
                .request(reqwest::Method::GET, "/v1/check", None)
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                if replace && !reject_new {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                }
            );
            assert_eq!(
                *calls.lock().await,
                if replace {
                    vec!["old-token", "new-token"]
                } else {
                    vec!["old-token"]
                }
            );
            assert!(client.token.read().await.is_empty());
            tokio::fs::remove_file(path).await.unwrap();
            server.abort();
        }
    }

    #[test]
    fn token_file_deserializes_for_each_backend() {
        for section in ["vault", "vault_shared", "vault_local"] {
            let config: crate::config::Config = toml::from_str(&format!(
                "[{section}]\naddr = 'https://vault.example.com:8200'\ntoken_file = '/run/agent/token'\n"
            )).unwrap();
            let backend = match section {
                "vault" => config.vault,
                "vault_shared" => config.vault_shared,
                _ => config.vault_local,
            }
            .unwrap();
            assert!(backend
                .login_secret("RUSTGUAC_ABSENT_TEST_SECRET")
                .unwrap()
                .is_empty());
            assert_eq!(
                backend.token_file.unwrap(),
                std::path::PathBuf::from("/run/agent/token")
            );
        }
    }

    #[tokio::test]
    async fn agent_token_file_reopens_atomic_rotation_without_auth_or_renew_requests() {
        use axum::{extract::Request, http::StatusCode, routing::any, Json, Router};
        let calls = Arc::new(tokio::sync::Mutex::new(Vec::<(String, String)>::new()));
        let recorded = calls.clone();
        let app = Router::new().fallback(any(move |request: Request| {
            let recorded = recorded.clone();
            async move {
                assert_eq!(request.headers()["X-Vault-Namespace"], "example-ns");
                let token = request.headers()["X-Vault-Token"]
                    .to_str()
                    .unwrap()
                    .to_string();
                let status = if token.is_empty() {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::OK
                };
                recorded
                    .lock()
                    .await
                    .push((request.uri().path_and_query().unwrap().to_string(), token));
                (
                    status,
                    Json(serde_json::json!({"data": {"keys": ["team/"]}})),
                )
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let path = std::env::temp_dir().join(format!("rustguac-agent-{}", uuid::Uuid::new_v4()));
        tokio::fs::write(&path, "synthetic-agent-one\n")
            .await
            .unwrap();
        let mut config = base_config();
        config.addr = format!("http://{addr}");
        config.role_id.clear();
        config.token_file = Some(path.clone());
        config.namespace = Some("example-ns".into());
        let client = Arc::new(VaultClient::new(&config, "").await.unwrap());
        client.spawn_renewal_task();
        client
            .request(reqwest::Method::GET, "/v1/check", None)
            .await
            .unwrap();
        assert_eq!(client.kv_list("/v1/folders").await.unwrap(), vec!["team/"]);
        let replacement = path.with_extension("next");
        tokio::fs::write(&replacement, "synthetic-agent-two\n")
            .await
            .unwrap();
        tokio::fs::rename(replacement, &path).await.unwrap();
        client
            .request(reqwest::Method::GET, "/v1/check", None)
            .await
            .unwrap();
        assert_eq!(client.kv_list("/v1/folders").await.unwrap(), vec!["team/"]);
        assert_eq!(
            *calls.lock().await,
            vec![
                (
                    "/v1/auth/token/lookup-self".into(),
                    "synthetic-agent-one".into()
                ),
                ("/v1/check".into(), "synthetic-agent-one".into()),
                ("/v1/folders?list=true".into(), "synthetic-agent-one".into()),
                ("/v1/check".into(), "synthetic-agent-two".into()),
                ("/v1/folders?list=true".into(), "synthetic-agent-two".into()),
            ]
        );
        tokio::fs::remove_file(path).await.unwrap();
        assert!(client
            .request(reqwest::Method::GET, "/v1/check", None)
            .await
            .is_err());
        assert!(client.kv_list("/v1/folders").await.is_err());
        assert_eq!(calls.lock().await.len(), 5);
        server.abort();
    }

    fn base_config() -> VaultConfig {
        VaultConfig {
            addr: "https://vault.example.com:8200".into(),
            mount: "secret".into(),
            base_path: "rustguac".into(),
            role_id: "test-role-id".into(),
            jwt_auth: None,
            token_file: None,
            namespace: None,
            instance_name: None,
            tls_skip_verify: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        }
    }

    #[test]
    fn test_build_client_defaults() {
        let config = base_config();
        let client = build_vault_http_client(&config);
        assert!(client.is_ok());
    }

    #[test]
    fn test_build_client_tls_skip_verify() {
        let mut config = base_config();
        config.tls_skip_verify = true;
        let client = build_vault_http_client(&config);
        assert!(client.is_ok());
    }

    #[test]
    fn test_build_client_ca_cert_missing_file() {
        let mut config = base_config();
        config.ca_cert = Some("/nonexistent/ca.pem".into());
        let err = build_vault_http_client(&config).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("failed to read CA cert"), "got: {}", msg);
        assert!(msg.contains("/nonexistent/ca.pem"), "got: {}", msg);
    }

    #[test]
    fn test_build_client_ca_cert_invalid_pem() {
        // reqwest::Certificate::from_pem rejects PEM with valid headers but
        // garbage DER content.
        let dir = std::env::temp_dir().join("rustguac-test-vault-tls");
        let _ = std::fs::create_dir_all(&dir);
        let ca_path = dir.join("bad-ca.pem");
        let bad_pem =
            "-----BEGIN CERTIFICATE-----\nDEFINITELYnotvalid!!!\n-----END CERTIFICATE-----\n";
        std::fs::write(&ca_path, bad_pem.as_bytes()).unwrap();

        let mut config = base_config();
        config.ca_cert = Some(ca_path.to_str().unwrap().into());
        let result = build_vault_http_client(&config);
        assert!(result.is_err(), "expected error for invalid PEM");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_build_client_client_cert_without_key() {
        let dir = std::env::temp_dir().join("rustguac-test-vault-tls-nokey");
        let _ = std::fs::create_dir_all(&dir);
        let cert_path = dir.join("client.pem");
        std::fs::write(&cert_path, b"placeholder").unwrap();

        let mut config = base_config();
        config.client_cert = Some(cert_path.to_str().unwrap().into());
        // client_key intentionally None
        let err = build_vault_http_client(&config).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("client_key is missing"), "got: {}", msg);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_build_client_client_cert_missing_file() {
        let mut config = base_config();
        config.client_cert = Some("/nonexistent/client.pem".into());
        config.client_key = Some("/nonexistent/client-key.pem".into());
        let err = build_vault_http_client(&config).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("failed to read client cert"), "got: {}", msg);
    }

    #[test]
    fn test_build_client_client_key_missing_file() {
        let dir = std::env::temp_dir().join("rustguac-test-vault-tls-keyfile");
        let _ = std::fs::create_dir_all(&dir);
        let cert_path = dir.join("client.pem");
        std::fs::write(&cert_path, b"placeholder cert").unwrap();

        let mut config = base_config();
        config.client_cert = Some(cert_path.to_str().unwrap().into());
        config.client_key = Some("/nonexistent/client-key.pem".into());
        let err = build_vault_http_client(&config).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("failed to read client key"), "got: {}", msg);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_build_client_valid_ca_cert() {
        let dir = std::env::temp_dir().join("rustguac-test-vault-tls-valid");
        let _ = std::fs::create_dir_all(&dir);
        let ca_path = dir.join("ca.pem");

        // Generate a real self-signed cert via openssl
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                "/dev/null",
                "-out",
                ca_path.to_str().unwrap(),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=Test CA",
            ])
            .output()
            .expect("openssl must be available for this test");
        assert!(output.status.success(), "openssl failed: {:?}", output);

        let mut config = base_config();
        config.ca_cert = Some(ca_path.to_str().unwrap().into());
        let result = build_vault_http_client(&config);
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_config_deserialize_tls_fields() {
        let toml_str = r#"
            addr = "https://vault.example.com:8200"
            role_id = "test-role"
            ca_cert = "/opt/rustguac/certs/ca.pem"
            client_cert = "/opt/rustguac/certs/client.pem"
            client_key = "/opt/rustguac/certs/client-key.pem"
            tls_skip_verify = true
        "#;
        let config: VaultConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(
            config.ca_cert.as_deref(),
            Some("/opt/rustguac/certs/ca.pem")
        );
        assert_eq!(
            config.client_cert.as_deref(),
            Some("/opt/rustguac/certs/client.pem")
        );
        assert_eq!(
            config.client_key.as_deref(),
            Some("/opt/rustguac/certs/client-key.pem")
        );
        assert!(config.tls_skip_verify);
    }

    #[test]
    fn test_config_deserialize_no_tls_fields() {
        let toml_str = r#"
            addr = "https://vault.example.com:8200"
            role_id = "test-role"
        "#;
        let config: VaultConfig = toml::from_str(toml_str).unwrap();
        assert!(config.ca_cert.is_none());
        assert!(config.client_cert.is_none());
        assert!(config.client_key.is_none());
        assert!(!config.tls_skip_verify);
    }

    #[test]
    fn test_validate_name_ok() {
        assert!(validate_name("my-entry.v2").is_ok());
        assert!(validate_name("a").is_ok());
    }

    #[test]
    fn test_validate_name_rejects_traversal() {
        assert!(validate_name("../etc").is_err());
        assert!(validate_name("foo/bar").is_err());
        assert!(validate_name(".config").is_err());
    }

    #[test]
    fn test_validate_name_rejects_empty_and_long() {
        assert!(validate_name("").is_err());
        assert!(validate_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn test_validate_path_ok() {
        assert!(validate_path("my-folder").is_ok());
        assert!(validate_path("Clients/Acme").is_ok());
        assert!(validate_path("Clients/Acme/Servers").is_ok());
        assert!(validate_path("a/b/c/d").is_ok());
    }

    #[test]
    fn test_validate_path_rejects_bad_input() {
        assert!(validate_path("").is_err()); // empty
        assert!(validate_path("/leading").is_err()); // leading slash
        assert!(validate_path("trailing/").is_err()); // trailing slash
        assert!(validate_path("a//b").is_err()); // empty segment
        assert!(validate_path("a/../b").is_err()); // traversal
        assert!(validate_path("a/.config/b").is_err()); // reserved name
        assert!(validate_path(&format!("a/{}", "x".repeat(65))).is_err()); // segment too long
    }

    #[test]
    fn test_build_client_mtls_pkcs8_key() {
        // This test reproduces issue #51: PKCS#8 keys from OpenBao should work.
        let dir = std::env::temp_dir().join("rustguac-test-vault-mtls");
        let _ = std::fs::create_dir_all(&dir);
        let cert_path = dir.join("client.pem");
        let key_path = dir.join("client-key.pem");

        // Generate CA
        let ca_key = dir.join("ca-key.pem");
        let ca_cert_path = dir.join("ca.pem");
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_cert_path.to_str().unwrap(),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=Test CA",
            ])
            .output()
            .expect("openssl needed");
        assert!(status.status.success(), "CA gen failed");

        // Generate client cert signed by CA (PKCS#8 key — OpenBao default)
        let csr_path = dir.join("client.csr");
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                csr_path.to_str().unwrap(),
                "-nodes",
                "-subj",
                "/CN=client",
            ])
            .output()
            .expect("openssl needed");
        assert!(status.status.success(), "CSR gen failed");

        let status = std::process::Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-in",
                csr_path.to_str().unwrap(),
                "-CA",
                ca_cert_path.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                cert_path.to_str().unwrap(),
                "-days",
                "1",
            ])
            .output()
            .expect("openssl needed");
        assert!(status.status.success(), "client cert gen failed");

        // Verify the key is PKCS#8 (BEGIN PRIVATE KEY, not BEGIN EC PRIVATE KEY)
        let key_pem = std::fs::read_to_string(&key_path).unwrap();
        assert!(
            key_pem.contains("BEGIN PRIVATE KEY"),
            "expected PKCS#8 key, got: {}",
            key_pem.lines().next().unwrap_or("")
        );

        let mut config = base_config();
        config.ca_cert = Some(ca_cert_path.to_str().unwrap().into());
        config.client_cert = Some(cert_path.to_str().unwrap().into());
        config.client_key = Some(key_path.to_str().unwrap().into());
        let result = build_vault_http_client(&config);
        assert!(
            result.is_ok(),
            "mTLS with PKCS#8 key failed: {:?}",
            result.err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_build_client_mtls_fullchain_cert() {
        // Test with fullchain cert (leaf + CA) — as OpenBao typically delivers.
        let dir = std::env::temp_dir().join("rustguac-test-vault-mtls-chain");
        let _ = std::fs::create_dir_all(&dir);
        let key_path = dir.join("client-key.pem");
        let fullchain_path = dir.join("client-fullchain.pem");

        // Generate CA
        let ca_key = dir.join("ca-key.pem");
        let ca_cert_path = dir.join("ca.pem");
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_cert_path.to_str().unwrap(),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=Test CA",
            ])
            .output()
            .expect("openssl needed");
        assert!(status.status.success());

        // Generate client cert
        let csr_path = dir.join("client.csr");
        let leaf_path = dir.join("client-leaf.pem");
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                csr_path.to_str().unwrap(),
                "-nodes",
                "-subj",
                "/CN=client",
            ])
            .output()
            .expect("openssl needed");
        assert!(status.status.success());

        let status = std::process::Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-in",
                csr_path.to_str().unwrap(),
                "-CA",
                ca_cert_path.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                leaf_path.to_str().unwrap(),
                "-days",
                "1",
            ])
            .output()
            .expect("openssl needed");
        assert!(status.status.success());

        // Build fullchain: leaf + CA (as OpenBao delivers)
        let leaf = std::fs::read_to_string(&leaf_path).unwrap();
        let ca = std::fs::read_to_string(&ca_cert_path).unwrap();
        std::fs::write(&fullchain_path, format!("{}{}", leaf, ca)).unwrap();

        let mut config = base_config();
        config.ca_cert = Some(ca_cert_path.to_str().unwrap().into());
        config.client_cert = Some(fullchain_path.to_str().unwrap().into());
        config.client_key = Some(key_path.to_str().unwrap().into());
        let result = build_vault_http_client(&config);
        assert!(
            result.is_ok(),
            "mTLS with fullchain cert failed: {:?}",
            result.err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_user_key_is_the_old_sanitised_form() {
        assert_eq!(legacy_user_key("alice@example.com"), "alice_at_example.com");
        assert_eq!(legacy_user_key("bob+tag@foo.co"), "bobtag_at_foo.co");
        assert_eq!(legacy_user_key("../../evil"), "....evil");
    }

    #[test]
    fn plain_emails_keep_their_old_key() {
        for email in [
            "alice@example.com",
            "Alice.Smith@Example.COM",
            "a-b.c@d-e.f",
            "x@y",
        ] {
            assert_eq!(user_key(email), legacy_user_key(email), "{email}");
        }
        // Mixed case is kept, so a mixed-case user's existing data is found.
        assert_eq!(user_key("Alice@Example.com"), "Alice_at_Example.com");
    }

    #[test]
    fn other_emails_get_an_escaped_key() {
        assert_eq!(user_key("bob+x@d.com"), "~bob_2bx_40d.com");
        assert_eq!(user_key("a_b@c"), "~a_5fb_40c");
        assert_eq!(user_key("j\u{f6}e@x"), "~j_c3_b6e_40x");
        assert_eq!(user_key("../../evil"), "~.._2f.._2fevil");
        assert_eq!(user_key("a@b@c"), "~a_40b_40c");
        assert_eq!(user_key("@d"), "~_40d");
        assert_eq!(user_key(""), "~");
        assert!(!user_key("a/b@c").contains('/'));
    }

    #[test]
    fn user_keys_do_not_collide_where_legacy_keys_did() {
        let pairs = [
            ("bob+x@d", "bobx@d"),
            ("a_at_b@c", "a@b_at_c"),
            ("x@at_y", "x_at@y"),
            ("j\u{f6}e@x", "je@x"),
            ("Alice@x", "alice@x"),
        ];
        for (a, b) in pairs {
            if a.eq_ignore_ascii_case(b) {
                assert_ne!(legacy_user_key(a), legacy_user_key(b));
            } else {
                assert_eq!(legacy_user_key(a), legacy_user_key(b), "{a} / {b}");
            }
            assert_ne!(user_key(a), user_key(b), "{a} / {b}");
        }
    }

    /// Decode an escaped key, to show the encoding is injective.
    fn decode_escaped(key: &str) -> Vec<u8> {
        let body = key.strip_prefix('~').expect("escaped");
        let bytes = body.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'_' {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        out
    }

    #[test]
    fn escaped_keys_decode_and_never_look_like_legacy_keys() {
        let emails = [
            "bob+x@d",
            "a_at_b@c",
            "a@b_at_c",
            "x@at_y",
            "x_at@y",
            "j\u{f6}e@x",
            "no-at-sign",
            "_at_",
            "~x@y",
            "e_61",
            "a",
        ];
        for email in emails {
            let key = user_key(email);
            assert!(key.starts_with('~'), "{email}");
            assert_eq!(decode_escaped(&key), email.as_bytes(), "{email}");
            // Nothing the old scheme produces can start with `~`, so an
            // escaped key is never a legacy path, of this or any email.
            assert!(!legacy_user_key(email).contains('~'));
            for other in emails {
                assert_ne!(key, legacy_user_key(other), "{email} vs legacy {other}");
            }
        }
        // Every key is distinct across the whole set, plain ones included.
        let mut all: Vec<String> = emails
            .iter()
            .chain(["bobx@d", "je@x", "alice@x"].iter())
            .map(|e| user_key(e))
            .collect();
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n);
    }

    #[test]
    fn test_is_credential_variable() {
        assert!(is_credential_variable("$corp_user"));
        assert!(is_credential_variable("$lab_password"));
        assert!(is_credential_variable("$x"));
        assert!(!is_credential_variable("$"));
        assert!(!is_credential_variable("plain_text"));
        assert!(!is_credential_variable(""));
        assert!(!is_credential_variable("$has spaces"));
        assert!(is_credential_variable("$has-dashes")); // hyphens allowed since v0.8.0
    }

    #[test]
    fn folder_defaults_fill_only_entries_without_secrets() {
        let mut defaults = FolderDefaults::new();
        defaults.insert(
            "ssh".into(),
            DefaultCredentials {
                username: Some("root".into()),
                private_key: Some("-----BEGIN KEY-----".into()),
                ..Default::default()
            },
        );
        defaults.insert(
            "web".into(),
            DefaultCredentials {
                password: Some("router-pw".into()),
                ..Default::default()
            },
        );
        // username only: nothing to authenticate with
        defaults.insert(
            "rdp".into(),
            DefaultCredentials {
                username: Some("Administrator".into()),
                ..Default::default()
            },
        );

        // ssh entry without secrets: takes the key, keeps its own username
        let mut e = AddressBookEntry {
            session_type: "ssh".into(),
            username: Some("admin".into()),
            ..Default::default()
        };
        assert!(apply_folder_defaults(&mut e, &defaults));
        assert_eq!(e.username.as_deref(), Some("admin"));
        assert_eq!(e.private_key.as_deref(), Some("-----BEGIN KEY-----"));
        assert!(e.password.is_none());

        // no username at all: the default's username fills it
        let mut e = AddressBookEntry {
            session_type: "web".into(),
            ..Default::default()
        };
        assert!(apply_folder_defaults(&mut e, &defaults));
        assert_eq!(e.password.as_deref(), Some("router-pw"));
        assert!(e.username.is_none(), "web defaults carry no username");

        // an entry with its own secret is left alone
        let mut e = AddressBookEntry {
            session_type: "ssh".into(),
            password: Some("own".into()),
            ..Default::default()
        };
        assert!(!apply_folder_defaults(&mut e, &defaults));
        assert_eq!(e.password.as_deref(), Some("own"));
        assert!(e.private_key.is_none());

        // defaults with no secret do nothing; a type without defaults too
        let mut e = AddressBookEntry {
            session_type: "rdp".into(),
            ..Default::default()
        };
        assert!(!apply_folder_defaults(&mut e, &defaults));
        assert!(e.username.is_none());
        let mut e = AddressBookEntry {
            session_type: "vnc".into(),
            ..Default::default()
        };
        assert!(!apply_folder_defaults(&mut e, &defaults));

        // an entry set to prompt keeps prompting: no defaults for it
        let mut e = AddressBookEntry {
            session_type: "ssh".into(),
            prompt_credentials: Some(true),
            ..Default::default()
        };
        assert!(!entry_takes_folder_defaults(&e));
        assert!(!apply_folder_defaults(&mut e, &defaults));
        assert!(e.private_key.is_none());
    }

    /// #425: an RDP or VNC entry set to `no_password` connects with no
    /// prompt and is never lent the folder's password; prompting wins, and
    /// other types ignore the flag.
    #[test]
    fn no_password_entries_connect_without_prompt_or_defaults() {
        let mut defaults = FolderDefaults::new();
        for t in ["rdp", "vnc", "ssh"] {
            defaults.insert(
                t.into(),
                DefaultCredentials {
                    password: Some("folder-pw".into()),
                    ..Default::default()
                },
            );
        }
        let kiosk = |t: &str| AddressBookEntry {
            session_type: t.into(),
            username: Some("KIOSK\\guest".into()),
            no_password: Some(true),
            ..Default::default()
        };
        for t in ["rdp", "vnc"] {
            let mut e = kiosk(t);
            assert!(entry_connects_without_password(&e), "{t}");
            assert!(!entry_takes_folder_defaults(&e), "{t}");
            assert!(!apply_folder_defaults(&mut e, &defaults), "{t}");
            assert!(e.password.is_none(), "{t}: no folder password lent");
            let mut info = EntryInfo::from(("kiosk", &e));
            assert!(
                info.has_credentials,
                "{t}: listed as connectable, so no prompt"
            );
            assert_eq!(info.no_password, Some(true));
            info.apply_inherited(&e, Some(&defaults));
            assert!(!info.inherited_credentials, "{t}");
        }

        // prompting wins over no_password
        let mut e = kiosk("rdp");
        e.prompt_credentials = Some(true);
        assert!(!entry_connects_without_password(&e));
        assert!(!EntryInfo::from(("kiosk", &e)).has_credentials);

        // other types ignore it: an SSH entry still takes the defaults
        let mut e = kiosk("ssh");
        assert!(!entry_connects_without_password(&e));
        assert!(apply_folder_defaults(&mut e, &defaults));
        assert_eq!(e.password.as_deref(), Some("folder-pw"));

        // unset, an RDP entry with only a username still prompts
        let e = AddressBookEntry {
            session_type: "rdp".into(),
            username: Some("guest".into()),
            ..Default::default()
        };
        assert!(!entry_connects_without_password(&e));
        assert!(!EntryInfo::from(("plain", &e)).has_credentials);
    }

    /// In-memory stand-in for the two per-folder reads the defaults walk
    /// makes. `inherit` lists the folders whose `.config` has
    /// `inherit_from_parent: true`; everything else is treated as isolated,
    /// including folders with no `.config` at all.
    struct FakeDefaults {
        defaults: std::collections::HashMap<String, FolderDefaults>,
        inherit: std::collections::HashSet<String>,
    }

    impl DefaultsSource for FakeDefaults {
        async fn folder_defaults(
            &self,
            _scope: &str,
            folder: &str,
        ) -> Result<Option<FolderDefaults>, VaultError> {
            Ok(self.defaults.get(folder).cloned())
        }
        async fn takes_parent_defaults(
            &self,
            _scope: &str,
            folder: &str,
        ) -> Result<bool, VaultError> {
            Ok(self.inherit.contains(folder))
        }
    }

    fn ssh_key(key: &str) -> FolderDefaults {
        let mut d = FolderDefaults::new();
        d.insert(
            "ssh".into(),
            DefaultCredentials {
                private_key: Some(key.into()),
                ..Default::default()
            },
        );
        d
    }

    fn web_pw(pw: &str) -> FolderDefaults {
        let mut d = FolderDefaults::new();
        d.insert(
            "web".into(),
            DefaultCredentials {
                password: Some(pw.into()),
                ..Default::default()
            },
        );
        d
    }

    #[tokio::test]
    async fn effective_defaults_merge_nearest_first_through_inheriting_folders() {
        // corp/.defaults: ssh key + web pw; corp/linux/.defaults: ssh key only;
        // corp/linux/web has none. Every subfolder inherits.
        let mut defaults = std::collections::HashMap::new();
        let mut corp = ssh_key("corp-key");
        corp.extend(web_pw("corp-web"));
        defaults.insert("corp".to_string(), corp);
        defaults.insert("corp/linux".to_string(), ssh_key("linux-key"));
        let src = FakeDefaults {
            defaults,
            inherit: ["corp/linux", "corp/linux/web"]
                .into_iter()
                .map(String::from)
                .collect(),
        };

        let d = resolve_effective_defaults(&src, "shared", "corp/linux/web")
            .await
            .unwrap()
            .expect("defaults found on the path");
        // nearest folder wins per type; a type it lacks comes from higher up
        assert_eq!(d["ssh"].private_key.as_deref(), Some("linux-key"));
        assert_eq!(d["web"].password.as_deref(), Some("corp-web"));

        // nothing anywhere on the path: None, not an empty map
        let bare = FakeDefaults {
            defaults: Default::default(),
            inherit: ["a/b"].into_iter().map(String::from).collect(),
        };
        assert!(resolve_effective_defaults(&bare, "shared", "a/b")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn effective_defaults_stop_at_a_folder_that_does_not_inherit() {
        // corp lends an ssh key. corp/guests is isolated for access
        // (inherit_from_parent: false, shared with an outside user through
        // allowed_users); corp/guests/lab inherits from corp/guests. The
        // corp key must reach neither of them.
        let mut defaults = std::collections::HashMap::new();
        defaults.insert("corp".to_string(), ssh_key("corp-key"));
        let src = FakeDefaults {
            defaults: defaults.clone(),
            inherit: ["corp/guests/lab"].into_iter().map(String::from).collect(),
        };
        assert!(
            resolve_effective_defaults(&src, "shared", "corp/guests")
                .await
                .unwrap()
                .is_none(),
            "an isolated folder must not receive its parent's defaults"
        );
        assert!(
            resolve_effective_defaults(&src, "shared", "corp/guests/lab")
                .await
                .unwrap()
                .is_none(),
            "the walk must not cross the isolated folder on its way up"
        );

        // the isolated folder's own .defaults still apply to its entries and
        // to subfolders that inherit from it, but corp's key stays out
        defaults.insert("corp/guests".to_string(), web_pw("guest-web"));
        let src = FakeDefaults {
            defaults,
            inherit: ["corp/guests/lab"].into_iter().map(String::from).collect(),
        };
        for folder in ["corp/guests", "corp/guests/lab"] {
            let d = resolve_effective_defaults(&src, "shared", folder)
                .await
                .unwrap()
                .expect("the isolated folder's own defaults apply");
            assert_eq!(d["web"].password.as_deref(), Some("guest-web"));
            assert!(
                !d.contains_key("ssh"),
                "{folder}: corp's key crossed the boundary"
            );
        }

        // a folder with no .config is treated as isolated, as access does
        let src = FakeDefaults {
            defaults: [("corp".to_string(), ssh_key("corp-key"))]
                .into_iter()
                .collect(),
            inherit: Default::default(),
        };
        assert!(
            resolve_effective_defaults(&src, "shared", "corp/unconfigured")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn effective_defaults_propagate_read_errors() {
        struct Failing;
        impl DefaultsSource for Failing {
            async fn folder_defaults(
                &self,
                _s: &str,
                _f: &str,
            ) -> Result<Option<FolderDefaults>, VaultError> {
                Ok(Some(ssh_key("k")))
            }
            async fn takes_parent_defaults(&self, _s: &str, _f: &str) -> Result<bool, VaultError> {
                Err(VaultError::Forbidden)
            }
        }
        // a .config that cannot be read must not be mistaken for "inherits"
        assert!(resolve_effective_defaults(&Failing, "shared", "a/b")
            .await
            .is_err());
        // but a top-level folder never needs its config
        let d = resolve_effective_defaults(&Failing, "shared", "a")
            .await
            .unwrap();
        assert!(d.is_some());
    }

    #[test]
    fn parent_defaults_reach_only_the_parents_audience() {
        // Folder access is a union: a subfolder that inherits and also grants
        // someone of its own admits people the parent doesn't. corp/partner
        // inherits from corp but adds a contractor, so corp's default key
        // must not flow into it, or the contractor connects with it.
        let cfg = |inherit: bool, groups: &[&str], users: &[&str]| -> FolderConfig {
            serde_json::from_value(serde_json::json!({
                "allowed_groups": groups,
                "allowed_users": users,
                "inherit_from_parent": inherit,
            }))
            .unwrap()
        };
        assert!(cfg(true, &[], &[]).shares_parent_audience());
        assert!(
            !cfg(true, &[], &["contractor@ext.example"]).shares_parent_audience(),
            "an extra user is an extra audience"
        );
        assert!(
            !cfg(true, &["partners"], &[]).shares_parent_audience(),
            "an extra group is an extra audience"
        );
        assert!(
            !cfg(false, &[], &[]).shares_parent_audience(),
            "an isolated folder takes nothing from its parent"
        );
    }

    #[test]
    fn folder_defaults_stand_in_for_variables_only_when_allowed() {
        let mut defaults = FolderDefaults::new();
        defaults.insert(
            "rdp".into(),
            DefaultCredentials {
                username: Some("svc-acme".into()),
                password: Some("svc-pw".into()),
                domain: Some("ACME".into()),
                cover_variables: true,
                ..Default::default()
            },
        );
        let e = |v: serde_json::Value| -> AddressBookEntry { serde_json::from_value(v).unwrap() };
        let vars = e(serde_json::json!({"type": "rdp", "hostname": "h",
            "username": "$acme_username", "password": "$acme_password", "domain": "$acme_domain"}));

        let got = defaults_for_variables(&vars, &defaults).unwrap();
        assert_eq!(got.username.as_deref(), Some("svc-acme"));
        assert_eq!(got.password.as_deref(), Some("svc-pw"));
        assert_eq!(got.domain.as_deref(), Some("ACME"));
        assert!(entry_credential_variables(&got).is_empty());

        // Off unless the folder turns it on.
        let mut off = defaults.clone();
        off.get_mut("rdp").unwrap().cover_variables = false;
        assert!(defaults_for_variables(&vars, &off).is_none());
        // A prompting entry still prompts.
        let mut prompting = vars.clone();
        prompting.prompt_credentials = Some(true);
        assert!(defaults_for_variables(&prompting, &defaults).is_none());
        // No defaults for the type.
        let ssh = e(serde_json::json!({"type": "ssh", "hostname": "h", "password": "$p"}));
        assert!(defaults_for_variables(&ssh, &defaults).is_none());
        // A literal password with a variable username: never paired.
        let literal = e(serde_json::json!({"type": "rdp", "hostname": "h",
            "username": "$acme_username", "password": "own"}));
        assert!(defaults_for_variables(&literal, &defaults).is_none());
        // A variable a default cannot fill (the gateway's).
        let gw = e(serde_json::json!({"type": "rdp", "hostname": "h",
            "password": "$acme_password", "gateway_password": "$gw_password"}));
        assert!(defaults_for_variables(&gw, &defaults).is_none());
        // A literal username stays the entry's own, as for a bare entry.
        let named = e(serde_json::json!({"type": "rdp", "hostname": "h",
            "username": "Administrator", "password": "$acme_password"}));
        assert_eq!(
            defaults_for_variables(&named, &defaults)
                .unwrap()
                .username
                .as_deref(),
            Some("Administrator")
        );
        // Defaults that are variables themselves cannot stand in.
        let mut var_defaults = defaults.clone();
        var_defaults.get_mut("rdp").unwrap().password = Some("$tenant_password".into());
        assert!(defaults_for_variables(&vars, &var_defaults).is_none());
        // No variables: not this path (plain folder defaults handle it).
        let bare = e(serde_json::json!({"type": "rdp", "hostname": "h"}));
        assert!(defaults_for_variables(&bare, &defaults).is_none());

        // The listing says so, so the UI does not ask for the variables.
        let mut info = EntryInfo::from(("box", &vars));
        info.apply_inherited(&vars, Some(&defaults));
        assert!(info.variables_fallback);
        let mut info = EntryInfo::from(("box", &vars));
        info.apply_inherited(&vars, Some(&off));
        assert!(!info.variables_fallback);
        // And the flag is stored only when on.
        let stored = serde_json::to_value(&off["rdp"]).unwrap();
        assert!(stored.get("cover_variables").is_none());
    }

    #[test]
    fn folder_default_variables_are_the_users_to_fill_in() {
        let mut defaults = FolderDefaults::new();
        defaults.insert(
            "rdp".into(),
            DefaultCredentials {
                username: Some("$corp_username".into()),
                password: Some("$corp_password".into()),
                domain: Some("$corp_domain".into()),
                ..Default::default()
            },
        );
        let rdp = |v: serde_json::Value| -> AddressBookEntry { serde_json::from_value(v).unwrap() };
        let corp = vec!["corp_username", "corp_password", "corp_domain"];

        // A bare entry borrows the defaults, variables and all.
        let bare = rdp(serde_json::json!({"type": "rdp", "hostname": "h"}));
        assert_eq!(connect_credential_variables(&bare, Some(&defaults)), corp);
        assert!(connect_credential_variables(&bare, None).is_empty());
        // Its own username wins; the rest still come from the defaults.
        let named = rdp(serde_json::json!({"type": "rdp", "hostname": "h", "username": "admin"}));
        assert_eq!(
            connect_credential_variables(&named, Some(&defaults)),
            vec!["corp_password", "corp_domain"]
        );
        // An entry with its own secret, or set to prompt, borrows nothing.
        let own =
            rdp(serde_json::json!({"type": "rdp", "hostname": "h", "password": "$own_password"}));
        assert_eq!(
            connect_credential_variables(&own, Some(&defaults)),
            vec!["own_password"]
        );
        let prompting =
            rdp(serde_json::json!({"type": "rdp", "hostname": "h", "prompt_credentials": true}));
        assert!(connect_credential_variables(&prompting, Some(&defaults)).is_empty());
        // Defaults for another type lend nothing.
        let ssh = rdp(serde_json::json!({"type": "ssh", "hostname": "h"}));
        assert!(connect_credential_variables(&ssh, Some(&defaults)).is_empty());

        // The listing carries them, so the page flags them until set.
        let mut info = EntryInfo::from(("box", &bare));
        assert!(info.credential_variables.is_empty());
        info.apply_inherited(&bare, Some(&defaults));
        assert!(info.inherited_credentials);
        assert_eq!(info.credential_variables, corp);
    }

    #[test]
    fn entry_info_marks_inherited_credentials() {
        let mut defaults = FolderDefaults::new();
        defaults.insert(
            "ssh".into(),
            DefaultCredentials {
                private_key: Some("k".into()),
                ..Default::default()
            },
        );
        let e = AddressBookEntry {
            session_type: "ssh".into(),
            ..Default::default()
        };
        let mut info = EntryInfo::from(("box", &e));
        assert!(!info.has_credentials);
        info.apply_inherited(&e, Some(&defaults));
        assert!(info.has_credentials && info.inherited_credentials);

        // own secret: has_credentials without the inherited flag
        let e = AddressBookEntry {
            session_type: "ssh".into(),
            password: Some("p".into()),
            ..Default::default()
        };
        let mut info = EntryInfo::from(("box", &e));
        info.apply_inherited(&e, Some(&defaults));
        assert!(info.has_credentials && !info.inherited_credentials);

        // set to prompt: connecting prompts, so it is not labelled as using
        // the folder's credentials
        let e = AddressBookEntry {
            session_type: "ssh".into(),
            prompt_credentials: Some(true),
            ..Default::default()
        };
        let mut info = EntryInfo::from(("box", &e));
        info.apply_inherited(&e, Some(&defaults));
        assert!(!info.has_credentials && !info.inherited_credentials);

        // the JSON omits the flag when false
        let v = serde_json::to_value(&info).unwrap();
        assert!(v.get("inherited_credentials").is_none());
    }

    #[test]
    fn test_entry_credential_variables() {
        let entry = AddressBookEntry {
            username: Some("$corp_user".into()),
            password: Some("$corp_password".into()),
            domain: Some("CORP".into()), // literal, not a variable
            ..AddressBookEntry::default()
        };
        let vars = entry_credential_variables(&entry);
        assert_eq!(vars, vec!["corp_user", "corp_password"]);
    }

    #[test]
    fn test_resolve_credential_variables_success() {
        let entry = AddressBookEntry {
            username: Some("$corp_user".into()),
            password: Some("$corp_password".into()),
            domain: Some("CORP".into()),
            hostname: Some("rdp.example.com".into()),
            ..AddressBookEntry::default()
        };

        let mut creds = HashMap::new();
        creds.insert("corp_user".into(), "alice".into());
        creds.insert("corp_password".into(), "s3cret".into());

        let resolved = resolve_credential_variables(&entry, &creds).unwrap();
        assert_eq!(resolved.username.as_deref(), Some("alice"));
        assert_eq!(resolved.password.as_deref(), Some("s3cret"));
        assert_eq!(resolved.domain.as_deref(), Some("CORP")); // unchanged
        assert_eq!(resolved.hostname.as_deref(), Some("rdp.example.com")); // unchanged
    }

    // audit 2027-01, P15: a VDI entry with container_username "$vdi_user"
    // took the account name (container, home directory) from the caller.
    #[test]
    fn vdi_account_fields_are_never_filled_from_variables() {
        let entry = AddressBookEntry {
            session_type: "vdi".into(),
            container_username: Some("$vdi_user".into()),
            container_password: Some("$vdi_pass".into()),
            ..AddressBookEntry::default()
        };
        assert!(entry_credential_variables(&entry).is_empty());
        let creds: HashMap<String, String> = [("vdi_user", "alice"), ("vdi_pass", "pw")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let resolved = resolve_credential_variables(&entry, &creds).unwrap();
        // Left as written; making the session refuses it.
        assert_eq!(resolved.container_username.as_deref(), Some("$vdi_user"));
        assert_eq!(resolved.container_password.as_deref(), Some("$vdi_pass"));
    }

    #[test]
    fn test_resolve_credential_variables_missing() {
        let entry = AddressBookEntry {
            username: Some("$corp_user".into()),
            password: Some("$corp_password".into()),
            ..AddressBookEntry::default()
        };

        let creds = HashMap::new(); // empty
        let err = resolve_credential_variables(&entry, &creds).unwrap_err();
        assert_eq!(err, vec!["corp_user", "corp_password"]);
    }

    #[test]
    fn test_resolve_credential_variables_no_variables() {
        let entry = AddressBookEntry {
            username: Some("alice".into()),
            password: Some("literal_pass".into()),
            ..AddressBookEntry::default()
        };

        let creds = HashMap::new();
        let resolved = resolve_credential_variables(&entry, &creds).unwrap();
        assert_eq!(resolved.username.as_deref(), Some("alice"));
        assert_eq!(resolved.password.as_deref(), Some("literal_pass"));
    }

    #[test]
    fn test_enable_h264_serde_roundtrip() {
        // With enable_h264 set
        let json = r#"{"type":"rdp","hostname":"test","enable_gfx":true,"enable_h264":true}"#;
        let entry: AddressBookEntry = serde_json::from_str(json).unwrap();
        assert_eq!(entry.enable_h264, Some(true));
        let out = serde_json::to_string(&entry).unwrap();
        assert!(out.contains("\"enable_h264\":true"));

        // Without enable_h264 (defaults to None)
        let json2 = r#"{"type":"rdp","hostname":"test","enable_gfx":true}"#;
        let entry2: AddressBookEntry = serde_json::from_str(json2).unwrap();
        assert_eq!(entry2.enable_h264, None);

        // Explicit false
        let json3 = r#"{"type":"rdp","hostname":"test","enable_h264":false}"#;
        let entry3: AddressBookEntry = serde_json::from_str(json3).unwrap();
        assert_eq!(entry3.enable_h264, Some(false));
    }

    #[test]
    fn test_enable_printing_serde_roundtrip() {
        let entry: AddressBookEntry =
            serde_json::from_str(r#"{"type":"rdp","hostname":"test","enable_printing":true}"#)
                .unwrap();
        assert_eq!(entry.enable_printing, Some(true));

        let serialized = serde_json::to_string(&entry).unwrap();
        assert!(serialized.contains("\"enable_printing\":true"));

        let legacy: AddressBookEntry =
            serde_json::from_str(r#"{"type":"rdp","hostname":"test"}"#).unwrap();
        assert_eq!(legacy.enable_printing, None);
    }

    #[test]
    fn test_printer_name_serde_roundtrip() {
        let entry: AddressBookEntry = serde_json::from_str(
            r#"{"type":"rdp","hostname":"test","printer_name":"Office Printer"}"#,
        )
        .unwrap();
        assert_eq!(entry.printer_name.as_deref(), Some("Office Printer"));

        let serialized = serde_json::to_string(&entry).unwrap();
        assert!(serialized.contains("\"printer_name\":\"Office Printer\""));
    }

    // ── Path-traversal regression tests (v1.5.4 fix) ──────────────────────
    // Locks down the validate_name / validate_path invariants. Any future
    // relaxation of these rules (or a bug that re-opens `../` handling) must
    // fail these tests, not land silently.

    #[test]
    fn validate_name_accepts_plain_names() {
        assert!(validate_name("acme").is_ok());
        assert!(validate_name("acme-prod").is_ok());
        assert!(validate_name("acme_prod").is_ok());
        assert!(validate_name("host.example").is_ok());
        assert!(validate_name("A1b2C3").is_ok());
    }

    #[test]
    fn validate_name_rejects_traversal() {
        assert!(validate_name("..").is_err());
        assert!(validate_name(".").is_err());
        assert!(validate_name("../etc").is_err());
        assert!(validate_name("foo/bar").is_err());
        assert!(validate_name("foo\\bar").is_err());
    }

    #[test]
    fn validate_name_rejects_reserved() {
        assert!(validate_name(".config").is_err());
    }

    #[test]
    fn validate_name_rejects_encoded_traversal() {
        // Encoded forms should fail because `%` is not in the whitelist.
        assert!(validate_name("%2e%2e").is_err());
        assert!(validate_name("%2E%2E%2F").is_err());
        assert!(validate_name("..%2F..").is_err());
    }

    #[test]
    fn validate_name_rejects_nul_and_control() {
        assert!(validate_name("foo\0bar").is_err());
        assert!(validate_name("foo\nbar").is_err());
        assert!(validate_name("foo\tbar").is_err());
    }

    #[test]
    fn validate_name_rejects_unicode() {
        // Unicode letters/digits shouldn't sneak past the ascii-alphanumeric
        // whitelist (blocks homoglyph and normalization tricks).
        assert!(validate_name("café").is_err());
        assert!(validate_name("Ⅰ").is_err()); // Roman numeral 1
        assert!(validate_name("а").is_err()); // Cyrillic 'a'
    }

    #[test]
    fn validate_name_rejects_empty_and_overlong() {
        assert!(validate_name("").is_err());
        let overlong = "a".repeat(65);
        assert!(validate_name(&overlong).is_err());
        let at_limit = "a".repeat(64);
        assert!(validate_name(&at_limit).is_ok());
    }

    #[test]
    fn validate_name_rejects_spaces_and_special() {
        assert!(validate_name("foo bar").is_err());
        assert!(validate_name("foo;rm -rf").is_err());
        assert!(validate_name("foo$bar").is_err());
        assert!(validate_name("foo@bar").is_err());
    }

    #[test]
    fn validate_path_accepts_nested() {
        assert!(validate_path("Clients/Acme/Servers").is_ok());
        assert!(validate_path("a").is_ok());
        assert!(validate_path("a/b").is_ok());
    }

    #[test]
    fn validate_path_rejects_leading_or_trailing_slash() {
        assert!(validate_path("/foo").is_err());
        assert!(validate_path("foo/").is_err());
        assert!(validate_path("/").is_err());
    }

    #[test]
    fn validate_path_rejects_empty_segments() {
        assert!(validate_path("").is_err());
        assert!(validate_path("a//b").is_err());
        assert!(validate_path("a///b").is_err());
    }

    #[test]
    fn validate_path_rejects_traversal_in_any_segment() {
        assert!(validate_path("../etc").is_err());
        assert!(validate_path("foo/../etc").is_err());
        assert!(validate_path("foo/..").is_err());
        assert!(validate_path("foo/./bar").is_err());
    }

    #[test]
    fn validate_path_rejects_overlong() {
        let overlong = "a".repeat(257);
        assert!(validate_path(&overlong).is_err());
    }
}
