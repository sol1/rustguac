use crate::browser::BrowserManager;
use crate::config::{Config, DriveConfig};
use crate::drive;
use crate::guacd;
use crate::guacd::GuacdStream;
use crate::tunnel;
use crate::web::{WebManager, WebSession};
use chrono::{DateTime, Utc};
use ipnetwork::IpNetwork;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use tokio::time;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

/// Session type: SSH terminal, web browser, RDP, VNC, VDI container, direct
/// SPICE, or Proxmox VE console (SPICE brokered via the PVE spiceproxy API).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum SessionType {
    #[default]
    Ssh,
    Web,
    Rdp,
    Vnc,
    Vdi,
    Spice,
    Proxmox,
}

/// Parameters for creating a new session.
///
/// `Serialize` exists only so `reuse_fingerprint()` can hash the whole
/// request. Never send a serialised request anywhere or log it: it carries
/// every secret the session connects with.
#[derive(Debug, Deserialize, Serialize)]
pub struct CreateSessionRequest {
    #[serde(default)]
    pub session_type: SessionType,
    // SSH fields (optional for backwards compat)
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub generate_keypair: Option<bool>,
    // Web fields
    pub url: Option<String>,
    // RDP fields
    pub domain: Option<String>,
    pub gateway_hostname: Option<String>,
    pub gateway_port: Option<u16>,
    pub gateway_username: Option<String>,
    pub gateway_password: Option<String>,
    pub gateway_domain: Option<String>,
    /// RDS Connection Broker load-balance cookie (guacd `load-balance-info`).
    pub load_balance_info: Option<String>,
    pub security: Option<String>,
    /// RDP server keyboard layout (guacd `server-layout`).
    pub server_layout: Option<String>,
    pub ignore_cert: Option<bool>,
    /// NLA auth package: "kerberos", "ntlm", or empty (negotiate).
    pub auth_pkg: Option<String>,
    /// Kerberos KDC URL (optional).
    pub kdc_url: Option<String>,
    /// Kerberos ticket cache path (optional).
    pub kerberos_cache: Option<String>,
    // VNC fields
    pub color_depth: Option<u8>,
    // SSH tunnel / jump host fields (multi-hop)
    pub jump_hosts: Option<Vec<tunnel::JumpHost>>,
    // Legacy flat fields for backward compat (single jump host)
    pub jump_host: Option<String>,
    pub jump_port: Option<u16>,
    pub jump_username: Option<String>,
    pub jump_password: Option<String>,
    pub jump_private_key: Option<String>,
    // Common
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub dpi: Option<u32>,
    /// The browser's IANA time zone (`Intl.DateTimeFormat().resolvedOptions().timeZone`).
    /// guacd gives it to RDP and SSH; an invalid or missing one falls back to
    /// the rustguac machine's (`crate::timezone::for_session`).
    #[serde(default)]
    pub timezone: Option<String>,
    pub banner: Option<String>,
    /// Override drive/file transfer setting for this session.
    pub enable_drive: Option<bool>,
    /// Enable RDP printer redirection. Print jobs are delivered as PDFs to the browser.
    pub enable_printing: Option<bool>,
    /// Display name advertised for the redirected RDP printer.
    pub printer_name: Option<String>,
    // RDP RemoteApp (RAIL)
    pub remote_app: Option<String>,
    pub remote_app_dir: Option<String>,
    pub remote_app_args: Option<String>,
    // Recording overrides
    pub enable_recording: Option<bool>,
    /// Enable SSH typescript recording for this session (#159). Default
    /// off; SSH only; requires `[recording].typescript_path` configured.
    pub record_typescript: Option<bool>,
    /// Address book entry key (e.g. "shared/folder/entry") for recording metadata.
    pub address_book_entry: Option<String>,
    /// Address book folder name (for reporting).
    pub address_book_folder: Option<String>,
    /// Name of the entry protocol (#296); set by the API for an entry.
    #[serde(default)]
    pub address_book_protocol: Option<String>,
    /// Display name of the address book entry (for reporting).
    pub entry_display_name: Option<String>,
    /// Per-entry max recordings to keep.
    pub max_recordings: Option<u32>,
    /// Login script filename to run after browser spawns (web sessions only).
    pub login_script: Option<String>,
    /// Autofill credentials JSON for web sessions.
    /// Array of {"url", "username", "password"} with $USERNAME/$PASSWORD placeholders.
    pub autofill: Option<String>,
    /// Allowed domains for web sessions. When set, Chromium can only reach these domains.
    pub allowed_domains: Option<Vec<String>>,
    /// Web: browser to run ("chromium" or "firefox"); unset = site default.
    #[serde(default)]
    pub browser: Option<String>,
    /// Web: "container" or "host"; unset = site default. Entries only: an
    /// ad-hoc request always gets the site's mode and proxy settings.
    #[serde(default, skip_deserializing)]
    pub web_mode: Option<String>,
    /// Web: "direct" or an `[web.upstreams]` name. Entries only.
    #[serde(default, skip_deserializing)]
    pub web_proxy: Option<String>,
    /// Web: whether rustguac's proxy filters. Entries only.
    #[serde(default, skip_deserializing)]
    pub web_proxy_filter: Option<bool>,
    /// Web: the entry's browser settings (kiosk, URL lists, CA, extra
    /// policy). Entries only; container mode only.
    #[serde(default, skip_deserializing)]
    pub web_policy: Option<crate::web::policy::WebEntryPolicy>,
    /// Disable clipboard copy (server → client).
    /// VNC: ask the server to resize its screen to the browser window.
    /// Off by default: only servers with a virtual screen (Xvnc, TigerVNC)
    /// can, and one that can't leaves the session frozen.
    #[serde(default)]
    pub vnc_resize: Option<bool>,
    /// VNC: a network preset (`auto`, `lan`, `wan`, `slow`) choosing the
    /// encodings, compression and JPEG quality between the server and guacd,
    /// like UltraVNC Viewer's quick options. Unset or `auto`: the defaults.
    #[serde(default)]
    pub vnc_network: Option<String>,
    pub disable_copy: Option<bool>,
    /// Disable clipboard paste (client → server).
    pub disable_paste: Option<bool>,
    /// Enable RDP Graphics Pipeline Extension (GFX).
    pub enable_gfx: Option<bool>,
    /// RDP: connect to the console (admin) session.
    #[serde(default)]
    pub rdp_console: Option<bool>,
    /// RDP: resize method (`display-update`, `reconnect`, `none`).
    #[serde(default)]
    pub rdp_resize_method: Option<String>,
    /// Enable desktop composition (DWM) for RDP.
    pub enable_desktop_composition: Option<bool>,
    /// Show the remote desktop wallpaper (RDP).
    pub enable_wallpaper: Option<bool>,
    /// Enable window/control theming (RDP).
    pub enable_theming: Option<bool>,
    /// Show window contents while dragging (RDP).
    pub enable_full_window_drag: Option<bool>,
    /// Force lossless encoding (PNG only) for RDP.
    pub force_lossless: Option<bool>,
    /// Enable H.264 passthrough for RDP.
    pub enable_h264: Option<bool>,
    // VDI fields
    /// Docker image for VDI sessions (e.g. "myregistry/desktop:latest").
    pub container_image: Option<String>,
    /// CPU limit override for VDI container (fractional cores).
    pub container_cpu_limit: Option<f64>,
    /// Memory limit override for VDI container in MB.
    pub container_memory_limit: Option<u64>,
    /// Extra environment variables for VDI container.
    pub container_env: Option<std::collections::HashMap<String, String>>,
    /// Override idle timeout for VDI container in minutes.
    pub container_idle_timeout_mins: Option<u64>,
    /// Fixed VDI container username override (matches the baked-in account
    /// in container images that don't honour VDI_USERNAME). Auto-derived
    /// from the operator's identity when unset.
    pub container_username: Option<String>,
    /// Fixed VDI container password override matching `container_username`.
    /// Ephemerally generated when unset.
    pub container_password: Option<String>,
    /// Allow the owner to generate a Share URL for this session.
    /// Default false. For entry-derived sessions this is populated from
    /// the entry's `allow_sharing` flag; ad-hoc sessions are never
    /// shareable (per GitHub-less admin gating requirement).
    pub allow_sharing: Option<bool>,
    /// Open the client in fullscreen on connect (#154). Populated from
    /// the source entry's `fullscreen_on_connect` flag; ad-hoc sessions
    /// leave it None and the client behaves as if false.
    pub fullscreen_on_connect: Option<bool>,
    /// Auto-hide the clipboard/files side tabs when idle (they reappear
    /// when the pointer nears the left edge). Populated from the source
    /// entry; ad-hoc sessions leave it None (client behaves as if false).
    pub autohide_side_tabs: Option<bool>,
    /// SPICE: connect using TLS.
    pub spice_tls: Option<bool>,
    /// SPICE: TLS port (if the encrypted port differs from `port`).
    pub spice_tls_port: Option<u16>,
    /// SPICE: PEM CA certificate for verifying the server's TLS (e.g. a
    /// Proxmox cluster CA).
    pub spice_ca_cert: Option<String>,
    /// SPICE: expected TLS certificate subject (Proxmox "host-subject").
    pub spice_cert_subject: Option<String>,
    /// SPICE: proxy URL, e.g. a Proxmox SPICE proxy "http://host:3128".
    pub spice_proxy: Option<String>,
    /// Proxmox VE console (SessionType::Proxmox): PVE API base URL, a full URL
    /// including scheme and port (e.g. "https://pve.example.com:8006"). rustguac
    /// fetches a just-in-time SPICE ticket + config from the PVE spiceproxy API
    /// at connect.
    pub proxmox_url: Option<String>,
    /// Proxmox node name hosting the VM (e.g. "pve").
    pub proxmox_node: Option<String>,
    /// Proxmox VM id (QEMU) whose console to open.
    pub proxmox_vmid: Option<u32>,
    /// Proxmox API token id ("user@realm!tokenname") — the non-secret half.
    pub proxmox_token_id: Option<String>,
    /// Proxmox API token secret (the UUID half). Joined with the id as
    /// "id=secret" for the API. Kept separate so the id can be shown while the
    /// secret stays masked.
    pub proxmox_token_secret: Option<String>,
    /// Verify the PVE API server's TLS certificate (default false; PVE ships a
    /// self-signed cluster cert). Also controls SPICE-proxy cert verification.
    pub proxmox_verify_tls: Option<bool>,
    /// Total number of monitors to offer (SPICE/Proxmox multi-monitor). guacd
    /// is told `secondary-monitors = max_monitors - 1`, which it advertises to
    /// the client. Default 1 (single monitor).
    pub max_monitors: Option<u32>,
    /// Create the session on behalf of this user (their email). They become
    /// its creator and the only identity that may connect to it first.
    /// Admin callers only; handled by the API handler, never set internally.
    pub owner: Option<String>,
    /// Set by the API for ad-hoc sessions from non-admin callers: also fence
    /// the first jump host and Proxmox endpoints with the network
    /// allowlists. Connection entries and admins are trusted to name their
    /// own bastions and clusters. Never read from the request body.
    #[serde(skip)]
    pub fence_all_targets: bool,
    /// SSH terminal font size in points (SSH only; default 12).
    pub ssh_font_size: Option<u32>,
    /// SSH terminal colours, one of `guacd::SSH_COLOR_SCHEMES`.
    #[serde(default)]
    pub ssh_color_scheme: Option<String>,
    /// SSH: a command to run instead of the login shell; the session ends
    /// when it exits.
    #[serde(default)]
    pub ssh_command: Option<String>,
    /// Wake-on-LAN: send a magic packet before connecting (SSH/RDP/VNC).
    pub wol_send_packet: Option<bool>,
    /// Wake-on-LAN: target MAC address.
    pub wol_mac_addr: Option<String>,
    /// Wake-on-LAN: broadcast address.
    pub wol_broadcast_addr: Option<String>,
    /// Wake-on-LAN: UDP port.
    pub wol_udp_port: Option<u16>,
    /// Wake-on-LAN: wait time in seconds after sending the packet.
    pub wol_wait_time: Option<u32>,
}

impl CreateSessionRequest {
    /// Forget every field that only a saved Connections entry may set, for an
    /// ad-hoc request from anyone below admin. These name the entry the
    /// session belongs to and carry its admin's policy:
    ///
    /// - `address_book_entry` / `address_book_folder` / `entry_display_name`
    ///   / `address_book_protocol`
    ///   attribute the session and its recording to an entry. Claimed by an
    ///   ad-hoc caller together with `max_recordings`, per-entry rotation
    ///   would delete that entry's older recordings when the session ended.
    /// - `max_recordings` is that rotation limit.
    /// - `record_typescript` writes a plaintext terminal log; it is an
    ///   admin's choice per entry, not the caller's.
    /// - `container_username` / `container_password` pin a VDI session to a
    ///   fixed account. The username also names the container and its home
    ///   directory under `home_base`, so only an entry may choose it; an
    ///   ad-hoc session always gets the caller's own container.
    /// - `kerberos_cache` is a path on the rustguac host.
    /// - `allow_sharing` is the per-entry sharing switch. Without it an
    ///   ad-hoc session keeps the ad-hoc default.
    /// - `wol_*`: Wake-on-LAN makes rustguac send packets to an address of
    ///   the caller's choosing, so it is configured on entries.
    /// - `spice_proxy` and `kdc_url` name a host guacd connects to besides
    ///   the target (an HTTP proxy it sends CONNECT to, a Kerberos KDC), which
    ///   no allowlist fences, so only an entry may set them (audit 2027-01,
    ///   P9).
    /// - `container_env` goes into a VDI container whose entrypoint runs as
    ///   root; `BASH_ENV` alone runs any command there (audit 2027-01, P16).
    ///   The image is chosen by `apply_adhoc_policy`, from the site's list.
    pub fn clear_entry_only_fields(&mut self) {
        self.address_book_entry = None;
        self.address_book_folder = None;
        self.address_book_protocol = None;
        self.entry_display_name = None;
        self.max_recordings = None;
        self.record_typescript = None;
        self.container_username = None;
        self.container_password = None;
        self.container_env = None;
        self.kerberos_cache = None;
        self.allow_sharing = None;
        self.wol_send_packet = None;
        self.wol_mac_addr = None;
        self.wol_broadcast_addr = None;
        self.wol_udp_port = None;
        self.wol_wait_time = None;
        self.web_mode = None;
        self.web_proxy = None;
        self.web_proxy_filter = None;
        self.web_policy = None;
        self.spice_proxy = None;
        self.kdc_url = None;
    }

    /// Fields that only say how the session is drawn in this browser, not
    /// what it connects to or how. Two requests that differ only in these
    /// would open the same session, so they are left out of
    /// `reuse_fingerprint()`: a second click from a resized window, or a
    /// different devicePixelRatio, still reuses the Pending session.
    /// - `width`, `height`: the client's window or screen size.
    /// - `dpi`: the client's pixel density.
    /// - `timezone`: the browser's time zone.
    /// - `banner`: the label shown over the session in the client.
    const DISPLAY_ONLY_FIELDS: &'static [&'static str] =
        &["width", "height", "dpi", "timezone", "banner"];

    /// SHA-256, as hex, over the whole request except the display-only
    /// fields above. Two requests with the same fingerprint would open the
    /// same connection, as the same principal, with the same settings, so a
    /// fresh Pending session made from one can stand in for the other
    /// (`SessionManager::find_reusable_session`).
    ///
    /// Everything else counts, including fields added later: a retry with a
    /// different password, key, domain or jump credential, or an entry whose
    /// admin has since turned recording on, changed the security mode or
    /// enabled the drive, gets a new session. The hash is never logged or
    /// returned to a client, and a secret cannot be recovered from it.
    pub fn reuse_fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        // serde_json is built without `preserve_order`, so every object,
        // including the `container_env` map, is written with sorted keys
        // and the encoding is canonical. JSON also keeps an absent field
        // (null) apart from an empty one ("") and cannot confuse a value
        // boundary.
        let mut value = match serde_json::to_value(self) {
            Ok(v) => v,
            // Never expected. If it ever happens, return a fingerprint no
            // other request can match, so nothing is reused on a guess.
            Err(_) => return Uuid::new_v4().to_string(),
        };
        if let Some(obj) = value.as_object_mut() {
            for f in Self::DISPLAY_ONLY_FIELDS {
                obj.remove(*f);
            }
            // Set by the API, not the body, so serde skips it. It changes
            // which targets are fenced, so it counts.
            obj.insert(
                "fence_all_targets".into(),
                serde_json::Value::Bool(self.fence_all_targets),
            );
        }
        hex::encode(Sha256::digest(value.to_string().as_bytes()))
    }
}

/// The policy for an ad-hoc session: one built from the caller's request
/// rather than from a saved Connections entry. Every ad-hoc route applies it
/// to the finished request just before `SessionManager::create_session`.
///
/// Admins are trusted to set anything, so their request is left as sent and
/// only marked unfenced. For anyone else:
///
/// - every target, the first jump host and Proxmox endpoints included, is
///   checked against the network allowlists (`fence_all_targets`);
/// - the fields only a saved entry may set are dropped
///   (`clear_entry_only_fields`);
/// - recording may be turned on, never off: the site-wide setting is the
///   floor;
/// - the shared drive may be turned off, never on when `[drive]` leaves it
///   off;
/// - VDI CPU, memory and idle timeout are capped at the `[vdi]` defaults
///   (a default of 0 means no limit, and then nothing is capped);
/// - the VDI image is one from `[vdi] allowed_images`, or else
///   `[vdi] default_image` (`adhoc_vdi_image`).
pub fn apply_adhoc_policy(req: &mut CreateSessionRequest, is_admin: bool, config: &Config) {
    req.fence_all_targets = !is_admin;
    if is_admin {
        return;
    }
    req.clear_entry_only_fields();

    // `None` falls back to the site-wide setting, so a request may only
    // turn recording on.
    if req.enable_recording == Some(false) && config.recording_enabled() {
        req.enable_recording = None;
    }

    if req.enable_drive == Some(true) && !drive::is_drive_enabled(&config.drive, None) {
        req.enable_drive = None;
    }

    match config.vdi.as_ref() {
        Some(vdi) => {
            req.container_cpu_limit = req.container_cpu_limit.filter(|&c| {
                vdi.default_cpu_limit <= 0.0 || (c > 0.0 && c <= vdi.default_cpu_limit)
            });
            req.container_memory_limit = req.container_memory_limit.filter(|&m| {
                vdi.default_memory_limit == 0 || (m > 0 && m <= vdi.default_memory_limit)
            });
            req.container_idle_timeout_mins = req
                .container_idle_timeout_mins
                .filter(|&t| t <= vdi.idle_timeout_mins);
            req.container_image = adhoc_vdi_image(req.container_image.take(), vdi);
        }
        None => {
            req.container_cpu_limit = None;
            req.container_memory_limit = None;
            req.container_idle_timeout_mins = None;
            req.container_image = None;
        }
    }
}

/// The image a non-admin ad-hoc VDI session runs: the one asked for when
/// `[vdi] allowed_images` lists it, otherwise `[vdi] default_image`. An
/// empty `allowed_images` means "any image" for entries and admins, never
/// for an ad-hoc caller: any image on the Docker host would do, including
/// application images holding configuration or secrets, and the
/// entrypoint runs as root (audit 2027-01, P16).
fn adhoc_vdi_image(requested: Option<String>, vdi: &crate::config::VdiConfig) -> Option<String> {
    requested
        .filter(|img| vdi.allowed_images.contains(img))
        .or_else(|| vdi.default_image.clone())
}

/// Session status in the lifecycle.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum SessionStatus {
    /// guacd connected, waiting for browser
    Pending,
    /// Browser connected, session active
    Active,
    /// Session ended normally
    Completed,
    /// Session ended due to error
    Error,
    /// Session expired (no browser connected in time)
    Expired,
}

/// Public session info returned by the API.
#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    pub session_id: Uuid,
    pub session_type: SessionType,
    pub status: SessionStatus,
    pub created_at: DateTime<Utc>,
    /// Ended web session whose browser is kept for a reconnect: until when.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_kept_until: Option<DateTime<Utc>>,
    pub client_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_url: Option<String>,
    /// View-only counterpart of `share_url`: a separate token, so a
    /// recipient cannot upgrade it to control by editing the URL. Present
    /// exactly when `share_url` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_url_readonly: Option<String>,
    pub ws_url: String,
    pub hostname: String,
    pub username: String,
    pub active_connections: u32,
    pub created_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_book_entry: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_book_folder: Option<String>,
    /// Name of the entry protocol the session connects with (#296), for
    /// entries with more than one way in (`ssh`, `rdp`, `ssh-2222`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_book_protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumbnail_url: Option<String>,
    /// Open the client in fullscreen on connect (#154). Read by client.html
    /// from the /api/sessions/:id fetch; omitted when false/unset.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fullscreen_on_connect: bool,
    /// Auto-hide the clipboard/files side tabs when idle. Read by
    /// client.html from the /api/sessions/:id fetch; omitted when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub autohide_side_tabs: bool,
    /// Whether the browser should expose the session's file transfer drive.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub file_manager_enabled: bool,
    /// Browser delivery method for enabled RDP printer redirection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub printing_method: Option<crate::config::RdpPrintingMethod>,
}

/// Internal session state including the guacd connection.
pub struct Session {
    pub id: Uuid,
    pub session_type: SessionType,
    pub status: SessionStatus,
    pub created_at: DateTime<Utc>,
    pub hostname: String,
    pub username: String,
    pub url: Option<String>,
    pub banner: Option<String>,
    pub guacd_stream: Option<GuacdStream>,
    pub connection_id: String,
    pub share_token: String,
    /// Second share token whose joins are read-only (guacd drops their
    /// keyboard, mouse and clipboard input).
    pub share_token_ro: String,
    pub width: u32,
    pub height: u32,
    pub active_connections: u32,
    pub created_by: String,
    pub cancel: CancellationToken,
    pub web_session: Option<WebSession>,
    /// Connection params for deferred guacd connection (ephemeral keypair sessions).
    /// When set, the guacd connection is established when the WebSocket connects
    /// instead of at session creation time. With the session's time zone.
    pub deferred_params: Option<(guacd::ConnectionParams, Option<String>)>,
    /// Per-session drive directory path (RDP sessions with drive enabled).
    pub drive_path: Option<std::path::PathBuf>,
    /// SSH tunnel chain (jump hosts) — kept alive for the session duration.
    pub tunnels: Vec<tunnel::SshTunnel>,
    /// Docker container ID for VDI sessions.
    pub container_id: Option<String>,
    /// Docker container name for VDI sessions.
    pub container_name: Option<String>,
    /// Whether recording is enabled for this session.
    pub recording_enabled: bool,
    /// Address book entry key (e.g. "shared/folder/entry") for recording metadata.
    pub address_book_entry: Option<String>,
    /// Address book folder name (for reporting).
    pub address_book_folder: Option<String>,
    /// Name of the entry protocol the session uses (#296).
    pub address_book_protocol: Option<String>,
    /// Display name of the address book entry (for reporting).
    pub entry_display_name: Option<String>,
    /// Per-entry max recordings to keep (from address book entry).
    pub max_recordings: Option<u32>,
    /// Login script task handle (aborted on session cleanup).
    pub login_script_handle: Option<tokio::task::JoinHandle<()>>,
    /// Short-lived admin-issued viewer tokens (Shadow — plan in
    /// project_shadow_sessions_plan.md). Stores only a sha256 hex of the
    /// raw token, the admin that issued it, and expiry. Validated
    /// alongside share_token in validate_share_token; expired entries
    /// are pruned when new tokens are minted.
    pub shadow_tokens: Vec<ShadowToken>,
    /// Admin-controlled: does this session allow user-initiated
    /// sharing? Copied from the source entry's `allow_sharing` at
    /// creation. When false, `SessionInfo.share_url` is `None` — the
    /// Connections card hides its Share button. Does not block admin
    /// shadow (`/shadow`), which has its own audit trail.
    pub share_allowed: bool,
    /// Copied from the source entry's `fullscreen_on_connect` flag
    /// (#154). Surfaced verbatim in `SessionInfo` so client.html can
    /// trigger fullscreen on first user gesture after CONNECTED.
    pub fullscreen_on_connect: bool,
    /// `CreateSessionRequest::reuse_fingerprint()` of the request this
    /// session was created from. Compared, never logged or served, when a
    /// repeat Connect asks to reuse a Pending session.
    pub reuse_fingerprint: String,
    /// Web sessions from an entry: where the browser is kept if the viewer
    /// disconnects (`web::keep_key`).
    pub keep_key: Option<String>,
    /// When this session's browser first started, if it was kept from an
    /// earlier session. `session_max_duration_secs` counts from here, so
    /// reconnecting doesn't restart the clock.
    pub web_started_at: Option<DateTime<Utc>>,
    /// Copied from the source entry's `autohide_side_tabs` flag.
    /// Surfaced in `SessionInfo` so client.html can auto-hide the
    /// clipboard/files side tabs.
    pub autohide_side_tabs: bool,
    /// Whether the browser should expose the session's file transfer drive.
    pub file_manager_enabled: bool,
    /// Whether this session has RDP printer redirection enabled.
    pub printing_enabled: bool,
    /// Browser delivery method, set only when printer redirection is enabled.
    pub printing_method: Option<crate::config::RdpPrintingMethod>,
    /// When the owner first connected (the session became Active). The
    /// session history's duration counts from here to the last participant
    /// leaving.
    pub first_connected: Option<std::time::Instant>,
    /// How many joiner recordings this session has started (numbers them).
    pub joiner_recordings: u32,
    /// Joiner recordings being written now; rotation must not delete them.
    pub live_recordings: Vec<std::path::PathBuf>,
}

/// A short-lived viewer token issued by an admin to shadow an active session.
/// The raw token is handed to the admin once; only the hash is persisted in
/// memory so the token can't be lifted from a runtime snapshot.
#[derive(Debug, Clone)]
pub struct ShadowToken {
    pub token_hash: String,
    pub issued_by: String,
    pub expires_at: DateTime<Utc>,
    /// Joins with this token are view-only.
    pub read_only: bool,
}

/// Result of validating a share-or-shadow token. Callers use this to tell
/// owner traffic from admin-minted shadow viewers, and to audit each shadow
/// use (the raw mint is audited separately; re-use is logged per connection
/// so a leaked token's blast radius is observable after the fact).
#[derive(Debug, Clone, PartialEq)]
pub enum ShareTokenValidation {
    Invalid,
    /// The session's read/write share token.
    Owner,
    /// The session's read-only share token.
    OwnerReadOnly,
    Shadow {
        issued_by: String,
        read_only: bool,
    },
}

impl ShareTokenValidation {
    pub fn is_valid(&self) -> bool {
        !matches!(self, ShareTokenValidation::Invalid)
    }

    /// Whether a join made with this token must be view-only.
    pub fn is_read_only(&self) -> bool {
        match self {
            ShareTokenValidation::OwnerReadOnly => true,
            ShareTokenValidation::Shadow { read_only, .. } => *read_only,
            ShareTokenValidation::Owner | ShareTokenValidation::Invalid => false,
        }
    }
}

fn generate_share_token() -> String {
    let mut rng = rand::rng();
    let bytes: [u8; 16] = rng.random();
    hex::encode(bytes)
}

/// Resolve the RDP NLA authentication package for this session.
///
/// Precedence: per-entry (or per-request) value if non-empty, else the
/// server-wide `[rdp] default_auth_pkg`, else `"ntlm"`. We default to
/// NTLM because Kerberos requires a KDC reachable via DNS (often over
/// TCP) and its failure mode is a silent hang that looks like a stuck
/// RDP connection. Admins who actually run Kerberos-integrated hosts
/// can set `default_auth_pkg = "kerberos"` or `"negotiate"` in
/// `config.toml`.
fn resolve_rdp_auth_pkg(entry_value: Option<&str>, config: &Config) -> Option<String> {
    if let Some(v) = entry_value {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(ref rdp) = config.rdp {
        if let Some(ref pkg) = rdp.default_auth_pkg {
            let trimmed = pkg.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    Some("ntlm".to_string())
}

#[cfg(test)]
mod auth_pkg_tests {
    use super::*;

    fn cfg(default_auth_pkg: Option<&str>) -> Config {
        Config {
            rdp: Some(crate::config::RdpConfig {
                default_auth_pkg: default_auth_pkg.map(|s| s.to_string()),
                allow_printing: false,
                printing_method: crate::config::RdpPrintingMethod::default(),
            }),
            ..Config::default()
        }
    }

    #[test]
    fn entry_value_wins_over_server_default() {
        let c = cfg(Some("ntlm"));
        assert_eq!(
            resolve_rdp_auth_pkg(Some("kerberos"), &c),
            Some("kerberos".into())
        );
    }

    #[test]
    fn empty_entry_value_falls_through_to_server_default() {
        let c = cfg(Some("kerberos"));
        assert_eq!(resolve_rdp_auth_pkg(Some(""), &c), Some("kerberos".into()));
        assert_eq!(
            resolve_rdp_auth_pkg(Some("   "), &c),
            Some("kerberos".into())
        );
    }

    #[test]
    fn no_entry_no_config_defaults_to_ntlm() {
        let c = Config::default();
        assert_eq!(resolve_rdp_auth_pkg(None, &c), Some("ntlm".into()));
    }

    #[test]
    fn empty_config_default_falls_through_to_ntlm() {
        let c = cfg(Some(""));
        assert_eq!(resolve_rdp_auth_pkg(None, &c), Some("ntlm".into()));
    }

    #[test]
    fn server_default_applies_when_entry_none() {
        let c = cfg(Some("negotiate"));
        assert_eq!(resolve_rdp_auth_pkg(None, &c), Some("negotiate".into()));
    }
}

/// Parse a host and port from a full URL ("https://host:8006") or a bare
/// authority ("host:3128" / "host"), falling back to `default_port` when the
/// input carries no explicit port. Used to tunnel Proxmox's PVE API and SPICE
/// proxy endpoints through a jump-host chain.
fn parse_host_port(input: &str, default_port: u16) -> Result<(String, u16), SessionError> {
    let parsed = if input.contains("://") {
        Url::parse(input)
    } else {
        Url::parse(&format!("tcp://{input}"))
    }
    .map_err(|e| SessionError::ValidationError(format!("invalid host/URL '{input}': {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| SessionError::ValidationError(format!("no host in '{input}'")))?
        .to_string();
    let port = parsed.port().unwrap_or(default_port);
    Ok((host, port))
}

/// Validate the network for the connection rustguac itself will make.
///
/// Without jump hosts that is the target host, so the target is checked against
/// the protocol's allowlist. With a jump-host chain, rustguac only ever dials
/// hop 0 -- the target's name is resolved by the last hop and need not resolve
/// here at all, so resolving it locally would reject perfectly valid
/// bastion-only names, and an address it did resolve to would say nothing
/// about where the bastion connects. Hop 0 is fenced, for untrusted callers,
/// where the chain is built (`fence_all_targets`); what lies beyond it is the
/// bastion's to permit.
async fn check_session_network(
    target_host: &str,
    target_port: u16,
    allowed: &[String],
    jump_hops: &[tunnel::JumpHost],
) -> Result<(), SessionError> {
    if jump_hops.is_empty() {
        return check_allowed_network(target_host, target_port, allowed).await;
    }
    tracing::debug!(
        target = %target_host,
        "Jump chain configured -- target resolved by the bastion, not checked here"
    );
    Ok(())
}

/// Where guacd's RDP connection goes: the gateway (if any) and the target.
#[derive(Debug)]
struct RdpRoute {
    /// The RD Gateway host guacd dials, when one is used.
    gateway: Option<String>,
    /// The `hostname` guacd is given.
    target: String,
}

/// Validate the RDP endpoint that the daemon will dial. With RD Gateway, the
/// target is resolved from the gateway's network, so only the gateway needs
/// a local allowlist check. For untrusted ad-hoc callers, pin that gateway to
/// the address returned by the check to prevent a second DNS lookup from
/// changing the destination. Without a gateway or jump hosts the target is
/// checked and pinned the same way (see [`guacd_target`]).
async fn check_rdp_session_network(
    target_host: &str,
    target_port: u16,
    gateway_host: Option<&str>,
    gateway_port: Option<u16>,
    allowed: &[String],
    jump_hops: &[tunnel::JumpHost],
    fence_all_targets: bool,
) -> Result<RdpRoute, SessionError> {
    if let Some(gateway_host) = gateway_host {
        if !jump_hops.is_empty() {
            return Err(SessionError::ValidationError(
                "RD Gateway cannot be combined with SSH jump hosts".into(),
            ));
        }

        // guacd dials the gateway itself, so it gets the same rule as a
        // target (audit 2027-01, review of P8): a fenced caller's gateway is
        // the checked address; an entry's or admin's keeps its name, which
        // FreeRDP checks the gateway certificate against, only when every
        // address the name resolves to is allowed.
        let gateway = guacd_target(
            gateway_host,
            gateway_port.unwrap_or(443),
            allowed,
            fence_all_targets,
        )
        .await
        .map_err(|e| SessionError::ValidationError(format!("RD Gateway: {e}")))?;
        tracing::debug!(
            target = %target_host,
            gateway = %gateway,
            "RDP target resolved by RD Gateway, not checked locally"
        );
        return Ok(RdpRoute {
            gateway: Some(gateway),
            target: target_host.to_string(),
        });
    }

    if !jump_hops.is_empty() {
        // The bastion resolves the target (see `check_session_network`).
        return Ok(RdpRoute {
            gateway: None,
            target: target_host.to_string(),
        });
    }
    let target = guacd_target(target_host, target_port, allowed, fence_all_targets).await?;
    Ok(RdpRoute {
        gateway: None,
        target,
    })
}

/// Check that a host resolves to an IP within the allowed CIDR networks.
///
/// Passes if ANY resolved address is allowed. Callers that can connect by
/// address should use [`allowed_address`] and dial the address it returns,
/// since a hostname re-resolved later (by guacd, say) can give a different
/// answer than it gave here.
async fn check_allowed_network(
    host: &str,
    port: u16,
    allowed: &[String],
) -> Result<(), SessionError> {
    allowed_address(host, port, allowed).await.map(|_| ())
}

/// Longest a target hostname lookup may take before the connect fails.
const DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Resolve `host:port` without tying up the async runtime.
///
/// The system resolver blocks, and with a DNS server that does not answer it
/// blocks for its whole retry budget (tens of seconds). Called directly from
/// a request handler, a few of those occupied every tokio worker thread, and
/// rustguac stopped answering anything, health checks included, until they
/// gave up. `lookup_host` runs the resolver on the blocking thread pool, and
/// the timeout fails this one connect promptly instead of holding it open.
async fn resolve_host(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, SessionError> {
    match tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(addrs)) => Ok(addrs.collect()),
        Ok(Err(e)) => Err(SessionError::ValidationError(format!(
            "failed to resolve host '{}': {}",
            host, e
        ))),
        Err(_) => Err(SessionError::ValidationError(format!(
            "failed to resolve host '{}': DNS did not answer within {} seconds",
            host,
            DNS_TIMEOUT.as_secs()
        ))),
    }
}

/// Resolve `host` and return the first address inside the allowlist.
///
/// Dialling this address, rather than handing the hostname on, pins the
/// connection to what was actually checked. Otherwise a hostname whose DNS
/// the caller controls could resolve to an allowed address for the check and
/// to an internal one (guacd, Vault, a metadata service) for the connection.
/// Addresses outside the allowlist are ignored rather than rejected, so a
/// dual-stack host whose IPv6 address is not listed still works over IPv4.
pub(crate) async fn allowed_address(
    host: &str,
    port: u16,
    allowed: &[String],
) -> Result<std::net::IpAddr, SessionError> {
    check_target(host, port, Some(allowed)).await.map(|c| c.ip)
}

/// Resolve `host` for a connection that no allowlist fences (a saved entry,
/// an admin), and return the first address that is not rustguac's own
/// (127.0.0.2). Dial this address rather than the name, as with
/// [`allowed_address`].
pub(crate) async fn unfenced_address(
    host: &str,
    port: u16,
) -> Result<std::net::IpAddr, SessionError> {
    check_target(host, port, None).await.map(|c| c.ip)
}

/// What [`check_target`] found.
struct CheckedTarget {
    /// The first address that passed: the one to dial.
    ip: std::net::IpAddr,
    /// Whether the host is an address literal rather than a name.
    literal: bool,
    /// Whether every address the name resolved to passed. Only then may the
    /// name itself be handed to a daemon that resolves it again.
    all_allowed: bool,
}

/// Resolve `host` once and check its addresses: against `allowed` when it is
/// given, otherwise only against rustguac's own address (127.0.0.2), which is
/// never a target whatever the allowlists say (GHSA-x9rq-pxm3-hqpx).
async fn check_target(
    host: &str,
    port: u16,
    allowed: Option<&[String]>,
) -> Result<CheckedTarget, SessionError> {
    let networks: Option<Vec<IpNetwork>> = allowed.map(|list| {
        list.iter()
            .filter_map(|s| s.parse::<IpNetwork>().ok())
            .collect()
    });

    if networks.as_ref().is_some_and(|n| n.is_empty()) {
        return Err(SessionError::ValidationError(
            "no valid CIDR networks configured in allowlist".into(),
        ));
    }

    // The shared allowlist rules (crate::allowlist): canonical form, no
    // loopback or link-local through a catch-all entry, never 127.0.0.2.
    let allowed_ip = |ip: std::net::IpAddr| match networks.as_ref() {
        Some(n) => crate::allowlist::ip_allowed(ip, n),
        None => !crate::internal_addr::is_internal(ip),
    };

    // Try parsing host as an IP address directly first
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let ip = ip.to_canonical();
        if crate::internal_addr::is_internal(ip) {
            return Err(SessionError::ValidationError(format!(
                "host {} is reserved for rustguac's own connections",
                host
            )));
        }
        if allowed_ip(ip) {
            return Ok(CheckedTarget {
                ip,
                literal: true,
                all_allowed: true,
            });
        }
        if crate::allowlist::needs_explicit_entry(ip) {
            return Err(SessionError::ValidationError(format!(
                "host {} is not in the allowed network list (loopback, link-local and \
                 cloud metadata addresses must be listed explicitly, in an entry no wider \
                 than a /8 for IPv4 or a /10 for IPv6; 0.0.0.0/0 and ::/0 do not cover them)",
                host
            )));
        }
        return Err(SessionError::ValidationError(format!(
            "host {} is not in the allowed network list",
            host
        )));
    }

    // Resolve hostname to IP addresses
    let addrs = resolve_host(host, port).await?;

    if addrs.is_empty() {
        return Err(SessionError::ValidationError(format!(
            "host '{}' did not resolve to any addresses",
            host
        )));
    }

    let ip = addrs
        .iter()
        .map(|a| a.ip().to_canonical())
        .find(|ip| allowed_ip(*ip))
        .ok_or_else(|| {
            SessionError::ValidationError(if networks.is_some() {
                format!(
                    "host '{}' resolves to addresses not in the allowed network list",
                    host
                )
            } else {
                format!(
                    "host '{}' resolves only to addresses reserved for rustguac's own connections",
                    host
                )
            })
        })?;
    Ok(CheckedTarget {
        ip,
        literal: false,
        all_allowed: addrs.iter().all(|a| allowed_ip(a.ip())),
    })
}

/// The host to hand guacd for a target it dials itself (RDP, SPICE), after
/// checking it against `allowed` (audit 2027-01, P8).
///
/// guacd resolves a name again (FreeRDP, spice-gtk) and takes whichever
/// address comes first, so a name with one allowed and one forbidden address,
/// or one whose DNS answer changes between the two lookups, would let the
/// check pass and the connection go elsewhere (a metadata service, an
/// internal host). So guacd is given the checked address:
///
/// - always for a fenced caller (an ad-hoc session from a non-admin);
/// - for a saved entry or an admin, the name is kept only when every address
///   it resolves to is allowed, since FreeRDP checks the server certificate
///   against the name it dials and Kerberos builds its SPN from it. Otherwise
///   the checked address is used and a warning logged.
async fn guacd_target(
    host: &str,
    port: u16,
    allowed: &[String],
    fence_all_targets: bool,
) -> Result<String, SessionError> {
    let checked = check_target(host, port, Some(allowed)).await?;
    if checked.literal || fence_all_targets {
        return Ok(checked.ip.to_string());
    }
    if checked.all_allowed {
        return Ok(host.to_string());
    }
    tracing::warn!(
        host = %host,
        address = %checked.ip,
        "Target name also resolves to addresses outside the allowlist; connecting to the \
         checked address instead of the name. Certificate name checks and Kerberos see the \
         address. List every address of the host, or use its address in the entry."
    );
    Ok(checked.ip.to_string())
}

/// A SPICE proxy an entry or admin set. An `http` proxy is pinned like the
/// one Proxmox returns ([`pinned_spice_proxy`]); any other is kept as written
/// (a TLS proxy needs its name) after checking that none of its addresses is
/// rustguac's own.
async fn unfenced_spice_proxy(proxy: &str) -> Result<String, SessionError> {
    if proxy.starts_with("http://") || !proxy.contains("://") {
        return pinned_spice_proxy(proxy, None).await;
    }
    refuse_internal(proxy, 3128).await?;
    Ok(proxy.to_string())
}

/// Refuse a host (a URL or `host[:port]`) that a daemon will resolve and
/// connect to itself, when any address it resolves to is rustguac's own
/// (127.0.0.2). For fields whose name must be kept as written, which only
/// entries and admins set. A name that does not resolve here is left to the
/// daemon, which uses the same resolver, rather than failing a session that
/// may not need it (a KDC, with NTLM to fall back on).
async fn refuse_internal(input: &str, default_port: u16) -> Result<(), SessionError> {
    let (host, port) = parse_host_port(input, default_port)?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<std::net::IpAddr> = match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => match resolve_host(bare, port).await {
            Ok(addrs) => addrs.into_iter().map(|a| a.ip()).collect(),
            Err(e) => {
                tracing::debug!(host = %bare, "Not checked here: {e}");
                Vec::new()
            }
        },
    };
    if addrs.into_iter().any(crate::internal_addr::is_internal) {
        return Err(SessionError::ValidationError(format!(
            "host {host} is reserved for rustguac's own connections"
        )));
    }
    Ok(())
}

/// A Proxmox VE API URL, reduced to what rustguac uses.
#[derive(Debug, PartialEq)]
struct PveUrl {
    /// `https` or `http`.
    scheme: String,
    /// Host name, or address literal without brackets.
    host: String,
    /// The port the API call goes to: the URL's, or its scheme's default.
    port: u16,
    /// The port tunnelled to through jump hosts: the URL's, or 8006.
    tunnel_port: u16,
}

/// Parse `proxmox_url`, which must be `scheme://host[:port]` with an optional
/// trailing `/`. rustguac appends the API paths itself; a caller's path,
/// query, fragment or user info used to be kept in front of them, which let
/// the call be aimed at any path of any service (audit 2027-01, P7).
fn parse_pve_url(input: &str) -> Result<PveUrl, SessionError> {
    let bad = |why: &str| {
        SessionError::ValidationError(format!(
            "proxmox_url must be https://host[:port] with nothing after it ({why})"
        ))
    };
    let url = Url::parse(input.trim()).map_err(|_| bad("not a URL"))?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return Err(bad("scheme"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("user info"));
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err(bad("path"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(bad("query or fragment"));
    }
    let host = match url.host() {
        Some(url::Host::Domain(d)) => d.to_string(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err(bad("no host")),
    };
    let port = url.port_or_known_default().ok_or_else(|| bad("port"))?;
    Ok(PveUrl {
        scheme: url.scheme().to_string(),
        host,
        port,
        tunnel_port: url.port().unwrap_or(8006),
    })
}

/// A SPICE proxy URL (`http://host:port`, as Proxmox returns it) rewritten to
/// the address that passed the check, so guacd connects where rustguac
/// checked (audit 2027-01, P8). With `allowed` the address must be in that
/// allowlist; without, it only may not be rustguac's own.
async fn pinned_spice_proxy(
    proxy: &str,
    allowed: Option<&[String]>,
) -> Result<String, SessionError> {
    let (host, port) = parse_host_port(proxy, 3128)?;
    let scheme = match Url::parse(proxy) {
        Ok(u) if proxy.contains("://") => u.scheme().to_string(),
        _ => "http".to_string(),
    };
    if scheme != "http" && scheme != "https" {
        return Err(SessionError::ValidationError(format!(
            "unsupported proxy scheme '{scheme}'"
        )));
    }
    // `parse_host_port` keeps IPv6 literals in brackets; strip them to parse.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let checked = check_target(bare, port, allowed).await?;
    Ok(format!("{scheme}://{}:{port}", dial_host(checked.ip)))
}

/// Longest Wake-on-LAN wait rustguac will ask guacd for, in seconds.
const MAX_WOL_WAIT_SECS: u32 = 600;
/// Bounds for the SSH terminal font size, in points.
const MIN_SSH_FONT: u32 = 6;
const MAX_SSH_FONT: u32 = 72;

/// Wake-on-LAN settings for guacd.
///
/// guacd sends the magic packet to whatever broadcast address and UDP port
/// it is given, then waits the given time before connecting, so for an
/// ad-hoc request from a non-admin these come from the caller. They are
/// dropped there: Wake-on-LAN is configured on connection entries. The
/// wait is capped either way so one session cannot hold a guacd process for
/// days.
fn wol_params(req: &CreateSessionRequest, fence_all_targets: bool) -> guacd::WolParams {
    if fence_all_targets {
        return guacd::WolParams::default();
    }
    guacd::WolParams {
        send_packet: req.wol_send_packet.unwrap_or(false),
        mac_addr: req.wol_mac_addr.clone(),
        broadcast_addr: req.wol_broadcast_addr.clone(),
        udp_port: req.wol_udp_port,
        wait_time: req.wol_wait_time.map(|t| t.min(MAX_WOL_WAIT_SECS)),
    }
}

/// The account a VDI session logs in as and who its container belongs to.
struct VdiIdentity {
    /// The account name, which also names the container
    /// (`rustguac-vdi-<name>`) and the home directory under `home_base`.
    username: String,
    /// The container's owner label (`vdi::user_owner` / `vdi::account_owner`).
    owner: String,
    /// Whether an unlabelled container from an older version may be used.
    adopt_unlabeled: bool,
    /// An old-style home directory name this user was not given (see
    /// `db::VdiAccount::legacy_home_left`).
    legacy_home_left: Option<String>,
}

/// Check the fixed VDI account fields of a request (from an entry or an
/// admin). The username names the container and the home directory under
/// `home_base`, so it must be a plain name: a `../` here would bind-mount
/// any host directory. Neither field may be a credential variable, and the
/// name is never a system account such as `root`, whose password the
/// image's entrypoint would set (audit 2027-01, P15).
fn check_vdi_account_fields(
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), SessionError> {
    for (field, value) in [
        ("container_username", username),
        ("container_password", password),
    ] {
        if value.is_some_and(crate::vault::is_credential_variable) {
            return Err(SessionError::ValidationError(format!(
                "{field} cannot be a credential variable: the VDI account is fixed per entry \
                 (see docs/vdi.md, Pattern B)"
            )));
        }
    }
    if let Some(name) = username.filter(|s| !s.is_empty()) {
        if !valid_vdi_username(name) {
            return Err(SessionError::ValidationError(
                "container_username must be 1-32 letters, digits, '.', '_' or '-', \
                 not starting with '.' or '-'"
                    .into(),
            ));
        }
        if crate::vdi::is_reserved_account(name) {
            return Err(SessionError::ValidationError(format!(
                "container_username '{name}' is a system account name"
            )));
        }
    }
    Ok(())
}

/// Why `vdi_identity` gave no identity.
#[derive(Debug)]
enum VdiIdentityError {
    Db(rusqlite::Error),
    /// The fixed `container_username` is (or was) a user's own account.
    UserAccount(String),
}

impl From<rusqlite::Error> for VdiIdentityError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e)
    }
}

/// The VDI identity of a session: the request's `container_username` when
/// set (only a saved entry or an admin can set it, see
/// `apply_adhoc_policy`), shared by everyone connecting with it; otherwise
/// the creator's own account, recorded in the database so that no two
/// identities share one (`db::vdi_account`). `home_taken` says whether a
/// home directory of a given name already exists.
///
/// A fixed name that is, or was, a user's own account is refused: it
/// would mount that user's home directory for everyone using the entry
/// (audit 2027-01, P15).
fn vdi_identity(
    db: &crate::db::Db,
    container_username: Option<&str>,
    created_by: &str,
    home_taken: impl Fn(&str) -> bool,
) -> Result<VdiIdentity, VdiIdentityError> {
    if let Some(name) = container_username.filter(|s| !s.is_empty()) {
        if crate::db::vdi_account_name_in_use(db, name)?
            || crate::db::vdi_account_name_in_use(db, &name.to_ascii_lowercase())?
        {
            return Err(VdiIdentityError::UserAccount(name.to_string()));
        }
        // No user's account has (or had) the name, so a container an older
        // version made under it is the entry's.
        return Ok(VdiIdentity {
            username: name.to_string(),
            owner: crate::vdi::account_owner(name),
            adopt_unlabeled: true,
            legacy_home_left: None,
        });
    }
    let account = crate::db::vdi_account(db, created_by, home_taken)?;
    Ok(VdiIdentity {
        username: account.name,
        owner: crate::vdi::owner_label(&crate::db::identity_owner(db, created_by)?),
        adopt_unlabeled: account.legacy,
        legacy_home_left: account.legacy_home_left,
    })
}

/// Whether a session is recorded: the request's choice, or the site-wide
/// setting when it makes none.
fn recording_enabled_for(enable_recording: Option<bool>, config: &Config) -> bool {
    enable_recording.unwrap_or(config.recording_enabled())
}

/// An address formatted for a `host:port` string (IPv6 in brackets), as
/// the SSH tunnel and probe code builds its dial address that way.
pub(crate) fn dial_host(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

impl Session {
    pub fn info(&self) -> SessionInfo {
        SessionInfo {
            session_id: self.id,
            session_type: self.session_type.clone(),
            status: self.status.clone(),
            created_at: self.created_at,
            browser_kept_until: None,
            client_url: format!("/client/{}", self.id),
            share_url: if self.share_allowed {
                Some(format!("/client/{}?token={}", self.id, self.share_token))
            } else {
                None
            },
            share_url_readonly: if self.share_allowed {
                Some(format!("/client/{}?token={}", self.id, self.share_token_ro))
            } else {
                None
            },
            ws_url: format!("/ws/{}", self.id),
            hostname: self.hostname.clone(),
            username: self.username.clone(),
            active_connections: self.active_connections,
            created_by: self.created_by.clone(),
            banner: self.banner.clone(),
            url: self.url.clone(),
            address_book_entry: self.address_book_entry.clone(),
            address_book_folder: self.address_book_folder.clone(),
            address_book_protocol: self.address_book_protocol.clone(),
            entry_display_name: self.entry_display_name.clone(),
            thumbnail_url: Some(format!("/api/sessions/{}/thumbnail", self.id)),
            fullscreen_on_connect: self.fullscreen_on_connect,
            autohide_side_tabs: self.autohide_side_tabs,
            file_manager_enabled: self.file_manager_enabled,
            printing_method: self.printing_method,
        }
    }
}

/// Manages all active sessions.
pub struct SessionManager {
    sessions: Arc<RwLock<HashMap<Uuid, Arc<Mutex<Session>>>>>,
    config: Config,
    web: Arc<WebManager>,
    guacd_tls: Option<TlsConnector>,
    db: Option<crate::db::Db>,
    vdi_driver: Option<Arc<dyn crate::vdi::VdiDriver>>,
    /// Set once shutdown starts: no new sessions, and sessions cancelled from
    /// here on are recorded as interrupted.
    shutting_down: std::sync::atomic::AtomicBool,
    /// WebSocket proxies still running, so shutdown can wait for them to
    /// write their history row and close their recording.
    live_proxies: std::sync::atomic::AtomicUsize,
}

/// Held by a WebSocket handler from the start of its proxy until its history
/// row is written. See [`SessionManager::shutdown_all`].
pub struct ProxyGuard<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for ProxyGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl SessionManager {
    pub fn new_with_db(config: Config, guacd_tls: Option<TlsConnector>, db: crate::db::Db) -> Self {
        let mut mgr = Self::new(config, guacd_tls);
        mgr.db = Some(db);
        mgr
    }

    pub fn new(config: Config, guacd_tls: Option<TlsConnector>) -> Self {
        // Ensure recording directory exists with restrictive permissions
        let rec_path = config.effective_recording_path();
        if let Err(e) = std::fs::create_dir_all(rec_path) {
            tracing::warn!("Failed to create recording directory: {}", e);
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(rec_path, std::fs::Permissions::from_mode(0o750));
            }
        }

        let browser_manager = Arc::new(BrowserManager::new(
            config.xvnc_path.clone(),
            config.chromium_path.clone(),
            config.display_range_start,
            config.display_range_end,
            config.cdp_port_range_start,
            config.cdp_port_range_end,
            std::path::PathBuf::from(&config.login_scripts_dir),
            config.login_script_timeout_secs,
        ));

        let vdi_driver = Self::init_vdi_driver(&config);
        let web = Arc::new(WebManager::new(
            config.web.clone(),
            browser_manager,
            config.xvnc_path.clone(),
            config.chromium_path.clone(),
        ));
        web.container_driver()
            .set_rules(crate::web::container::NetworkRules {
                allowed_networks: config
                    .web_allowed_networks
                    .iter()
                    .filter_map(|n| n.parse().ok())
                    .collect(),
                denied_addrs: {
                    // Host-mode browsers' DevTools ports, which Chromium
                    // binds on 127.0.0.1 (audit 2027-01, P18).
                    let mut denied = crate::web::own_addrs(&config.guacd_addr, &config.listen_addr);
                    denied.extend(crate::web::host_cdp_addrs(
                        config.cdp_port_range_start,
                        config.cdp_port_range_end,
                    ));
                    denied
                },
            });

        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            config,
            web,
            guacd_tls,
            db: None,
            vdi_driver,
            shutting_down: std::sync::atomic::AtomicBool::new(false),
            live_proxies: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// True once [`Self::shutdown_all`] has started.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Count a WebSocket proxy as live until the guard is dropped.
    pub fn proxy_guard(&self) -> ProxyGuard<'_> {
        self.live_proxies
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        ProxyGuard(&self.live_proxies)
    }

    /// End every session for a clean stop (SIGTERM). New sessions are refused,
    /// each session is cancelled and its browser processes and drive cleaned up
    /// as on a terminate, and the WebSocket proxies get up to `wait` to record
    /// history (as interrupted) and close their recordings. VDI containers are
    /// left running: they are found again by name after a restart. Rows still
    /// active after that (sessions nobody had connected to yet) are marked
    /// interrupted. Returns how many sessions were ended.
    pub async fn shutdown_all(&self, wait: std::time::Duration) -> usize {
        self.shutting_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let ids: Vec<Uuid> = self.sessions.read().await.keys().copied().collect();
        for id in &ids {
            self.delete_session(*id).await;
        }
        let deadline = tokio::time::Instant::now() + wait;
        while self.live_proxies.load(std::sync::atomic::Ordering::SeqCst) > 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let left = self.live_proxies.load(std::sync::atomic::Ordering::SeqCst);
        if left > 0 {
            tracing::warn!(left, "Shutdown: some sessions did not finish in time");
        }
        if let Some(ref db) = self.db {
            if let Err(e) = crate::db::mark_interrupted_sessions(db, true) {
                tracing::warn!(error = %e, "Shutdown: could not mark sessions interrupted");
            }
        }
        ids.len()
    }

    fn init_vdi_driver(config: &Config) -> Option<Arc<dyn crate::vdi::VdiDriver>> {
        let vdi_cfg = config.vdi.as_ref()?;
        if !vdi_cfg.enabled {
            return None;
        }
        match crate::vdi::DockerDriver::new(&vdi_cfg.docker_socket) {
            Ok(driver) => {
                let mut driver = driver
                    .with_ready_timeout(vdi_cfg.ready_timeout_secs)
                    .with_hardening(crate::vdi::docker::Hardening {
                        pids_limit: Some(vdi_cfg.pids_limit).filter(|&p| p > 0),
                        no_new_privileges: vdi_cfg.no_new_privileges,
                        cap_add: vdi_cfg.cap_add.clone(),
                    })
                    .with_container_hook(
                        vdi_cfg.container_hook_script.clone(),
                        vdi_cfg.container_hook_timeout_secs,
                    );
                match (vdi_cfg.port_range_start, vdi_cfg.port_range_end) {
                    (Some(start), Some(end)) => {
                        driver = match driver.with_host_port_range(start, end) {
                            Ok(driver) => driver,
                            Err(e) => {
                                tracing::error!("Failed to initialize VDI Docker driver: {}", e);
                                return None;
                            }
                        };
                    }
                    (None, None) => {}
                    _ => {
                        tracing::error!(
                            "Failed to initialize VDI Docker driver: port_range_start and port_range_end must be set together"
                        );
                        return None;
                    }
                }
                tracing::info!(
                    socket = %vdi_cfg.docker_socket,
                    idle_timeout_mins = vdi_cfg.idle_timeout_mins,
                    port_range_start = ?vdi_cfg.port_range_start,
                    port_range_end = ?vdi_cfg.port_range_end,
                    container_hook_script = ?vdi_cfg.container_hook_script,
                    "VDI Docker driver initialized"
                );
                Some(Arc::new(driver))
            }
            Err(e) => {
                tracing::error!("Failed to initialize VDI Docker driver: {}", e);
                None
            }
        }
    }

    /// Get the VDI driver (if enabled).
    pub fn vdi_driver(&self) -> Option<&dyn crate::vdi::VdiDriver> {
        self.vdi_driver.as_deref()
    }

    /// Read-only access to the config.
    pub fn web(&self) -> Arc<WebManager> {
        Arc::clone(&self.web)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Create a new session: connect to guacd, perform handshake, return session info.
    pub async fn create_session(
        &self,
        req: CreateSessionRequest,
        created_by: String,
    ) -> Result<SessionInfo, SessionError> {
        if self.is_shutting_down() {
            return Err(SessionError::ShuttingDown);
        }
        // Taken before any field of the request is moved out below.
        let reuse_fingerprint = req.reuse_fingerprint();
        // Where a web session's browser is filed when kept after a
        // disconnect, and where a kept one is looked for now.
        let keep_key = if matches!(req.session_type, SessionType::Web) {
            crate::web::keep_key(
                &created_by,
                req.address_book_entry.as_deref(),
                req.address_book_protocol.as_deref(),
            )
        } else {
            None
        };

        // Enforce session limits (only count active/pending sessions)
        {
            let sessions = self.sessions.read().await;
            let mut live = Vec::with_capacity(sessions.len());
            for session in sessions.values() {
                let s = session.lock().await;
                live.push((s.created_by.clone(), s.status.clone()));
            }
            if let Some(msg) = session_limit_reached(
                &live,
                &created_by,
                self.config.max_sessions,
                self.config.max_sessions_per_user,
            ) {
                return Err(SessionError::ValidationError(msg));
            }
        }

        let session_id = Uuid::new_v4();
        let raw_width = req.width.unwrap_or(1920);
        let raw_height = req.height.unwrap_or(1080);
        let raw_dpi = req.dpi.unwrap_or(96);
        let mut width = raw_width.clamp(640, 8192);
        let mut height = raw_height.clamp(480, 8192);
        let dpi = raw_dpi.clamp(16, 384);
        let timezone = crate::timezone::for_session(req.timezone.as_deref());
        if width != raw_width || height != raw_height || dpi != raw_dpi {
            tracing::warn!(
                session_id = %session_id,
                raw_width, raw_height, raw_dpi,
                clamped_width = width, clamped_height = height, clamped_dpi = dpi,
                "Clamped session dimensions to safe range"
            );
        }

        // Resolve jump hosts (SSH tunnel chain) up-front: the Proxmox branch
        // needs them to tunnel its PVE API + SPICE-proxy connections in-branch,
        // and the generic tunnel setup after the match uses them for the other
        // session types.
        let fence_all_targets = req.fence_all_targets;
        // Wake-on-LAN params, applied to SSH/RDP/VNC alike (passed through to guacd).
        let wol = wol_params(&req, fence_all_targets);
        let jump_hops: Vec<tunnel::JumpHost> = if let Some(hops) = req.jump_hosts {
            hops
        } else if let Some(ref jh) = req.jump_host {
            if !jh.is_empty() {
                vec![tunnel::JumpHost {
                    hostname: jh.clone(),
                    port: req.jump_port.unwrap_or(22),
                    username: req.jump_username.clone().unwrap_or_default(),
                    password: req.jump_password.clone(),
                    private_key: req.jump_private_key.clone(),
                    host_key: None,
                }]
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        // rustguac dials the first jump host itself, so for an untrusted
        // caller it is fenced by the SSH allowlist like any SSH target. For
        // everyone it is pinned to one checked address and may not be
        // rustguac's own (audit 2027-01, P6). Later hops are dialled from
        // inside the chain and resolve from the bastion's point of view.
        let mut jump_hops = jump_hops;
        if let Some(first) = jump_hops.first_mut() {
            let ip = if fence_all_targets {
                allowed_address(
                    &first.hostname,
                    first.port,
                    &self.config.ssh_allowed_networks,
                )
                .await
            } else {
                // Not "0.0.0.0/0": a catch-all entry does not admit loopback
                // (audit 2027-01, P10), and an entry's bastion may be there.
                unfenced_address(&first.hostname, first.port).await
            }
            .map_err(|e| SessionError::ValidationError(format!("jump host: {e}")))?;
            first.hostname = dial_host(ip);
        }
        // Tunnels the Proxmox branch establishes in-branch (PVE API + SPICE
        // proxy hops); merged into the session's tunnel list after the match.
        let mut proxmox_tunnels: Vec<tunnel::SshTunnel> = Vec::new();
        let mut printing_enabled = false;
        let mut printing_method = None;
        let mut web_choice: Option<crate::web::WebChoice> = None;
        // A web session's URL with its credential placeholders filled in:
        // for the browser (and its login script) only. The session keeps,
        // shows and logs the entry's URL as written (GHSA-6gqg-92j2-8w8w).
        let mut web_browser_url: Option<String> = None;

        let (
            mut conn_params,
            hostname,
            username,
            url,
            mut web_session,
            banner_override,
            session_drive_path,
            container_id,
            container_name,
        ) = match req.session_type {
            SessionType::Ssh => {
                let hostname = req.hostname.ok_or_else(|| {
                    SessionError::ValidationError("hostname is required for SSH sessions".into())
                })?;
                let port = req.port.unwrap_or(22);
                let username = req.username.clone().unwrap_or_default();

                // With jump hosts the bastion resolves the target, so keep the
                // name, unchecked: resolving it here would refuse a name only
                // the bastion can see. Otherwise guacd dials the address
                // checked here.
                let connect_host = if jump_hops.is_empty() {
                    allowed_address(&hostname, port, &self.config.ssh_allowed_networks)
                        .await?
                        .to_string()
                } else {
                    hostname.clone()
                };

                tracing::info!(
                    session_id = %session_id,
                    hostname = %hostname,
                    username = %username,
                    width,
                    height,
                    "Creating new SSH session"
                );

                let (private_key, ssh_banner) = if req.generate_keypair.unwrap_or(false) {
                    let (private_pem, public_key) =
                        ephemeral_ssh_keypair().map_err(SessionError::ValidationError)?;

                    let auth_keys_path = if username.is_empty() {
                        "~/.ssh/authorized_keys".to_string()
                    } else {
                        format!("~{}/.ssh/authorized_keys", username)
                    };

                    let mut banner = format!(
                        "Add this public key to {} on the target host:\n\n{}\n\nDo not click Continue until the key is installed — authentication will fail.",
                        auth_keys_path, public_key
                    );
                    if let Some(ref user_banner) = req.banner {
                        banner = format!("{}\n\n{}", user_banner, banner);
                    }

                    tracing::info!(session_id = %session_id, "Generated ephemeral SSH keypair");
                    (Some(private_pem), Some(banner))
                } else {
                    (req.private_key.clone(), None)
                };

                let drive_enabled = drive::is_drive_enabled(&self.config.drive, req.enable_drive);
                let drive_cfg = drive::drive_config_or_default(&self.config.drive);

                // SSH typescript recording (#159): per-connection opt-in
                // (default off), and only when a global typescript_path is
                // configured. rustguac expands the name template (guacd
                // uses it verbatim) so audit files are identifiable per
                // user + connection.
                let typescript = self
                    .config
                    .ssh_typescript()
                    .filter(|_| req.record_typescript == Some(true))
                    .map(|(path, name, create)| {
                        let template = name.as_deref().unwrap_or(DEFAULT_TYPESCRIPT_NAME);
                        let connection = req
                            .entry_display_name
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .unwrap_or(&hostname);
                        let expanded = expand_typescript_name(
                            template,
                            &username,
                            &hostname,
                            connection,
                            &session_id,
                            Utc::now(),
                        );
                        (path, expanded, create)
                    });
                let params = guacd::ConnectionParams::Ssh(guacd::SshParams {
                    hostname: connect_host,
                    port,
                    username: username.clone(),
                    password: req.password.clone(),
                    private_key,
                    width,
                    height,
                    // SSH terminal text size is driven by font_size, not device
                    // DPI. The client sends a devicePixelRatio-scaled DPI (correct
                    // for RDP/VNC) which would render the terminal font oversized
                    // on HiDPI displays, so pin SSH to a 96 baseline — the client
                    // auto-scales the canvas to fit regardless.
                    dpi: 96,
                    enable_sftp: drive_enabled,
                    sftp_disable_download: !drive_cfg.allow_download,
                    sftp_disable_upload: !drive_cfg.allow_upload,
                    disable_copy: req.disable_copy.unwrap_or(false),
                    disable_paste: req.disable_paste.unwrap_or(false),
                    typescript_path: typescript.as_ref().map(|(p, _, _)| p.clone()),
                    typescript_name: typescript.as_ref().map(|(_, n, _)| n.clone()),
                    create_typescript_path: typescript
                        .as_ref()
                        .map(|(_, _, c)| *c)
                        .unwrap_or(false),
                    font_size: req
                        .ssh_font_size
                        .map(|s| s.clamp(MIN_SSH_FONT, MAX_SSH_FONT)),
                    color_scheme: ssh_color_scheme(req.ssh_color_scheme.as_deref())?,
                    command: ssh_command(req.ssh_command.as_deref())?,
                    wol: wol.clone(),
                });
                (
                    params, hostname, username, None, None, ssh_banner, None, None, None,
                )
            }
            SessionType::Rdp => {
                let hostname = req.hostname.ok_or_else(|| {
                    SessionError::ValidationError("hostname is required for RDP sessions".into())
                })?;
                let port = req.port.unwrap_or(3389);
                let username = req.username.clone().unwrap_or_default();

                let route = check_rdp_session_network(
                    &hostname,
                    port,
                    req.gateway_hostname.as_deref(),
                    req.gateway_port,
                    &self.config.rdp_allowed_networks,
                    &jump_hops,
                    fence_all_targets,
                )
                .await?;
                let auth_pkg = resolve_rdp_auth_pkg(req.auth_pkg.as_deref(), &self.config);
                // Entries and admins only (cleared for ad-hoc callers); it
                // still may not be rustguac's own address (audit 2027-01, P9).
                if let Some(kdc) = req.kdc_url.as_deref().map(str::trim) {
                    if !kdc.is_empty() {
                        refuse_internal(kdc, 88)
                            .await
                            .map_err(|e| SessionError::ValidationError(format!("KDC URL: {e}")))?;
                    }
                }
                // A fenced caller's target is pinned to its address (audit
                // 2027-01, P8), and Kerberos builds the server's principal
                // from the name guacd dials, so it cannot work. Say so now
                // rather than let the login fail later.
                if route.target != hostname && auth_pkg.as_deref() == Some("kerberos") {
                    return Err(SessionError::ValidationError(format!(
                        "Kerberos authentication needs the server's name, but this session \
                         connects to {hostname} by its address ({}). Use NTLM or negotiate, \
                         or a saved connection entry.",
                        route.target
                    )));
                }
                if route.target != hostname && !req.ignore_cert.unwrap_or(false) {
                    tracing::info!(
                        %session_id,
                        host = %hostname,
                        address = %route.target,
                        "RDP target pinned to its checked address; FreeRDP checks the server \
                         certificate against the address, not the name"
                    );
                }

                tracing::info!(
                    session_id = %session_id,
                    hostname = %hostname,
                    username = %username,
                    width, height, dpi,
                    "Creating new RDP session"
                );

                let drive_enabled = drive::is_drive_enabled(&self.config.drive, req.enable_drive);
                let drive_cfg = drive::drive_config_or_default(&self.config.drive);
                let printing_requested = req.enable_printing.unwrap_or(false);
                let printing_allowed = self
                    .config
                    .rdp
                    .as_ref()
                    .is_some_and(|rdp| rdp.allow_printing);
                printing_enabled = printing_requested && printing_allowed;
                if printing_enabled {
                    printing_method = Some(
                        self.config
                            .rdp
                            .as_ref()
                            .map(|rdp| rdp.printing_method)
                            .unwrap_or_default(),
                    );
                }
                if printing_requested && !printing_allowed {
                    tracing::info!(%session_id, "Ignoring RDP printer redirection request because rdp.allow_printing is disabled");
                }
                tracing::info!(
                    %session_id,
                    drive_enabled,
                    entry_enable_drive = ?req.enable_drive,
                    has_drive_config = self.config.drive.is_some(),
                    drive_path = ?drive_cfg.drive_path,
                    "Drive configuration"
                );

                // Printer redirection is a separate RDP device and does not
                // need a redirected drive or a server-side directory.
                let session_drive_path = if drive_enabled {
                    match drive::create_session_dir(&drive_cfg, session_id) {
                        Ok(path) => Some(path),
                        Err(e) => {
                            tracing::warn!(session_id = %session_id, "Failed to create drive dir: {}", e);
                            None
                        }
                    }
                } else {
                    None
                };

                let rdp_ignore_cert = req.ignore_cert.unwrap_or(false);
                let rdp_security = req.security.clone();
                let rdp_enable_drive = session_drive_path.is_some();
                let rdp_drive_path = session_drive_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string());
                let rdp_drive_name = drive_cfg.drive_name.clone();
                tracing::info!(
                    %session_id,
                    ignore_cert = rdp_ignore_cert,
                    security = ?rdp_security,
                    enable_drive = rdp_enable_drive,
                    drive_path = ?session_drive_path,
                    domain = ?req.domain,
                    has_password = req.password.is_some(),
                    "RDP session params"
                );
                let params = guacd::ConnectionParams::Rdp(Box::new(guacd::RdpParams {
                    hostname: route.target,
                    port,
                    username: username.clone(),
                    password: req.password.clone(),
                    domain: req.domain.clone(),
                    gateway_hostname: route.gateway,
                    gateway_port: req.gateway_port,
                    gateway_username: req.gateway_username.clone(),
                    gateway_password: req.gateway_password.clone(),
                    gateway_domain: req.gateway_domain.clone(),
                    load_balance_info: req.load_balance_info.clone(),
                    security: rdp_security,
                    server_layout: req.server_layout.clone(),
                    width,
                    height,
                    dpi,
                    ignore_cert: rdp_ignore_cert,
                    enable_drive: rdp_enable_drive,
                    enable_printing: printing_enabled,
                    create_drive_path: session_drive_path.is_some(),
                    drive_path: rdp_drive_path,
                    drive_name: rdp_drive_name,
                    printer_name: req
                        .printer_name
                        .clone()
                        .filter(|name| !name.trim().is_empty())
                        .unwrap_or_else(|| "rustguac".to_string()),
                    disable_download: !drive_cfg.allow_download,
                    disable_upload: !drive_cfg.allow_upload,
                    auth_pkg,
                    kdc_url: req.kdc_url.clone(),
                    kerberos_cache: req.kerberos_cache.clone(),
                    remote_app: req.remote_app.clone(),
                    remote_app_dir: req.remote_app_dir.clone(),
                    remote_app_args: req.remote_app_args.clone(),
                    disable_copy: req.disable_copy.unwrap_or(false),
                    disable_paste: req.disable_paste.unwrap_or(false),
                    enable_gfx: req.enable_gfx.unwrap_or(false),
                    console: req.rdp_console.unwrap_or(false),
                    resize_method: req.rdp_resize_method.clone(),
                    enable_desktop_composition: req.enable_desktop_composition.unwrap_or(false),
                    enable_wallpaper: req.enable_wallpaper.unwrap_or(false),
                    enable_theming: req.enable_theming.unwrap_or(false),
                    enable_full_window_drag: req.enable_full_window_drag.unwrap_or(false),
                    force_lossless: req.force_lossless.unwrap_or(false),
                    enable_h264: req.enable_h264.unwrap_or(false),
                    secondary_monitors: req.max_monitors.unwrap_or(1).saturating_sub(1),
                    wol: wol.clone(),
                }));
                (
                    params,
                    hostname,
                    username,
                    None,
                    None,
                    None,
                    session_drive_path,
                    None,
                    None,
                )
            }
            SessionType::Vnc => {
                let hostname = req.hostname.ok_or_else(|| {
                    SessionError::ValidationError("hostname is required for VNC sessions".into())
                })?;
                let port = req.port.unwrap_or(5900);
                let username = req.username.clone().unwrap_or_default();

                // With jump hosts the bastion resolves the target, so keep the
                // name, unchecked: resolving it here would refuse a name only
                // the bastion can see. Otherwise guacd dials the address
                // checked here.
                let connect_host = if jump_hops.is_empty() {
                    allowed_address(&hostname, port, &self.config.vnc_allowed_networks)
                        .await?
                        .to_string()
                } else {
                    hostname.clone()
                };

                tracing::info!(
                    session_id = %session_id,
                    hostname = %hostname,
                    width, height, dpi,
                    "Creating new VNC session"
                );

                let preset = vnc_network(req.vnc_network.as_deref())?;
                let params = guacd::ConnectionParams::Vnc(guacd::VncParams {
                    hostname: connect_host,
                    port,
                    username: req.username.clone().filter(|u| !u.is_empty()),
                    password: req.password.clone(),
                    color_depth: req.color_depth.or(preset.and_then(|p| p.3)),
                    width,
                    height,
                    dpi,
                    disable_copy: req.disable_copy.unwrap_or(false),
                    disable_paste: req.disable_paste.unwrap_or(false),
                    // Off unless the entry says the server can resize.
                    display_resize: req.vnc_resize.unwrap_or(false),
                    encodings: preset.map(|p| p.0.to_string()),
                    compress_level: preset.map(|p| p.1),
                    quality_level: preset.map(|p| p.2),
                    wol: wol.clone(),
                });
                (
                    params, hostname, username, None, None, None, None, None, None,
                )
            }
            SessionType::Spice => {
                let username = req.username.clone().unwrap_or_default();

                // Direct SPICE connection to a SPICE server (e.g. libvirt/QEMU).
                let hostname = req.hostname.clone().ok_or_else(|| {
                    SessionError::ValidationError("hostname is required for SPICE sessions".into())
                })?;
                let port = req.port.unwrap_or(5900);
                // guacd is given the checked address, not a name spice-gtk
                // would resolve again (audit 2027-01, P8). Through jump hosts
                // the bastion resolves the target instead.
                let connect_host = if jump_hops.is_empty() {
                    let dial_port = if req.spice_tls.unwrap_or(false) {
                        req.spice_tls_port.unwrap_or(port)
                    } else {
                        port
                    };
                    guacd_target(
                        &hostname,
                        dial_port,
                        &self.config.vnc_allowed_networks,
                        fence_all_targets,
                    )
                    .await?
                } else {
                    hostname.clone()
                };

                // Set only by entries and admins (ad-hoc callers have it
                // cleared), so no allowlist applies; it still may not be
                // rustguac's own address (audit 2027-01, P9).
                let spice_proxy = match req.spice_proxy.as_deref().map(str::trim) {
                    Some(p) if !p.is_empty() => {
                        Some(unfenced_spice_proxy(p).await.map_err(|e| {
                            SessionError::ValidationError(format!("SPICE proxy: {e}"))
                        })?)
                    }
                    _ => None,
                };

                let spice = guacd::SpiceParams {
                    hostname: connect_host,
                    port,
                    password: req.password.clone(),
                    username: req.username.clone(),
                    tls: req.spice_tls.unwrap_or(false),
                    tls_port: req.spice_tls_port,
                    ca_cert: checked_spice_ca(req.spice_ca_cert.clone())?,
                    cert_subject: req.spice_cert_subject.clone(),
                    ignore_cert: req.ignore_cert.unwrap_or(false),
                    proxy: spice_proxy,
                    color_depth: req.color_depth,
                    width,
                    height,
                    dpi,
                    disable_copy: req.disable_copy.unwrap_or(false),
                    disable_paste: req.disable_paste.unwrap_or(false),
                    enable_audio: false,
                    // Secondary monitors = total requested minus the primary.
                    secondary_monitors: req.max_monitors.unwrap_or(1).saturating_sub(1),
                };
                tracing::info!(
                    session_id = %session_id,
                    hostname = %hostname,
                    width, height, dpi,
                    "Creating new SPICE session"
                );

                let params = guacd::ConnectionParams::Spice(Box::new(spice));
                (
                    params, hostname, username, None, None, None, None, None, None,
                )
            }
            SessionType::Proxmox => {
                let username = req.username.clone().unwrap_or_default();

                // Proxmox VE console: SPICE brokered through the PVE spiceproxy
                // API. Tickets are one-time and short-lived, so fetch a
                // just-in-time SPICE config at connect rather than storing it.
                let pve_url = req.proxmox_url.clone().ok_or_else(|| {
                    SessionError::ValidationError("Proxmox sessions require proxmox_url".into())
                })?;
                let vmid = req.proxmox_vmid.unwrap_or(0);
                if vmid == 0 {
                    return Err(SessionError::ValidationError(
                        "Proxmox sessions require proxmox_vmid".into(),
                    ));
                }
                // Verified unless the entry or request turns it off (audit
                // 2027-01, P11): the API token goes to whoever answers.
                let verify_tls = req.proxmox_verify_tls.unwrap_or(true);
                if !verify_tls {
                    tracing::warn!(
                        session_id = %session_id,
                        "Proxmox TLS verification is off for this session (proxmox_verify_tls = \
                         false): the API token and SPICE ticket go to whoever answers. Trust the \
                         cluster with [proxmox] ca_file or tls_fingerprints instead."
                    );
                }
                let trust = crate::pve::PveTrust::from_config(&self.config.proxmox);

                // Only scheme://host[:port]: the API paths are rustguac's.
                let api = parse_pve_url(&pve_url)?;
                if let Some(node) = req.proxmox_node.as_deref() {
                    if !node.trim().is_empty() && !crate::pve::valid_node_name(node.trim()) {
                        return Err(SessionError::ValidationError(
                            "proxmox_node is not a valid node name".into(),
                        ));
                    }
                }

                // Join the token id and secret into PVE's "id=secret" form. If
                // the secret is empty, treat the id as already-joined (lenient:
                // allows pasting a full "id=secret" into the id field).
                let token_id = req.proxmox_token_id.clone().unwrap_or_default();
                let secret = req.proxmox_token_secret.clone().unwrap_or_default();
                let api_token = if secret.is_empty() {
                    token_id
                } else {
                    format!("{token_id}={secret}")
                };

                // If jump hosts are configured, tunnel the PVE API endpoint so
                // the broker call reaches it through the bastion. The call
                // still names the API host, pinned to the tunnel's local end,
                // so its certificate is verified as on a direct connection.
                let broker = if !jump_hops.is_empty() {
                    let (mut tuns, api_local) =
                        tunnel::start_chain(&jump_hops, &api.host, api.tunnel_port)
                            .await
                            .map_err(|e| {
                                SessionError::ValidationError(format!(
                                    "Proxmox API tunnel failed: {e}"
                                ))
                            })?;
                    proxmox_tunnels.append(&mut tuns);
                    tracing::info!(
                        session_id = %session_id,
                        api_local = %api_local,
                        hops = jump_hops.len(),
                        "Tunnelled Proxmox PVE API through jump host(s)"
                    );
                    if api.host.parse::<std::net::IpAddr>().is_ok() {
                        // An address literal cannot be pinned by name: dial
                        // the tunnel and check the certificate against the
                        // address in the URL.
                        crate::pve::PveBroker {
                            base_url: format!("{}://{api_local}", api.scheme),
                            pin: None,
                            api_token,
                            verify_tls,
                            trust: crate::pve::PveTrust {
                                server_name: Some(api.host.clone()),
                                ..trust
                            },
                        }
                    } else {
                        crate::pve::PveBroker {
                            base_url: format!("{}://{}:{}", api.scheme, api.host, api_local.port()),
                            pin: Some((api.host.clone(), api_local)),
                            api_token,
                            verify_tls,
                            trust,
                        }
                    }
                } else {
                    // rustguac calls the PVE API itself, so the host is
                    // resolved once here and the call pinned to the address
                    // checked (audit 2027-01, P7). For an untrusted caller
                    // every address must be inside the same allowlist as
                    // direct SPICE; for everyone it may not be rustguac's own.
                    let allowed =
                        fence_all_targets.then_some(self.config.vnc_allowed_networks.as_slice());
                    let checked = check_target(&api.host, api.port, allowed)
                        .await
                        .map_err(|e| SessionError::ValidationError(format!("Proxmox API: {e}")))?;
                    if fence_all_targets && !checked.all_allowed {
                        return Err(SessionError::ValidationError(format!(
                            "Proxmox API: host '{}' resolves to addresses not in the allowed \
                             network list",
                            api.host
                        )));
                    }
                    let addr = std::net::SocketAddr::new(checked.ip, api.port);
                    if checked.literal {
                        crate::pve::PveBroker {
                            base_url: format!("{}://{}", api.scheme, addr),
                            pin: None,
                            api_token,
                            verify_tls,
                            trust,
                        }
                    } else {
                        crate::pve::PveBroker {
                            base_url: format!("{}://{}:{}", api.scheme, api.host, api.port),
                            pin: Some((api.host.clone(), addr)),
                            api_token,
                            verify_tls,
                            trust,
                        }
                    }
                };

                // The node is optional: if not given, resolve which node hosts
                // the VM via /cluster/resources (as the PVE web UI does), so the
                // node-scoped console API can be reached with only the VM id.
                let node = match req.proxmox_node.clone().filter(|n| !n.trim().is_empty()) {
                    Some(n) => n,
                    None => broker.resolve_node(vmid).await.map_err(|e| {
                        SessionError::ValidationError(format!("Proxmox node lookup failed: {e}"))
                    })?,
                };

                let mut cfg = broker
                    .fetch_spice_config(&node, vmid, None)
                    .await
                    .map_err(|e| {
                        SessionError::ValidationError(format!("Proxmox SPICE broker failed: {e}"))
                    })?;
                // guacd dials the SPICE proxy the API named. Hand it the
                // checked address, never the name, which spice-gtk would
                // resolve again (audit 2027-01, P8). Fenced callers are held
                // to the allowlist; for everyone the proxy may not be
                // rustguac's own address.
                if jump_hops.is_empty() {
                    let allowed = fence_all_targets.then_some(&self.config.vnc_allowed_networks);
                    cfg.proxy = pinned_spice_proxy(&cfg.proxy, allowed.map(|v| v.as_slice()))
                        .await
                        .map_err(|e| {
                            SessionError::ValidationError(format!("Proxmox SPICE proxy: {e}"))
                        })?;
                }
                tracing::info!(
                    session_id = %session_id,
                    node = %node,
                    vmid,
                    proxy = %cfg.proxy,
                    "Creating Proxmox VE SPICE console session"
                );

                // Tunnel the SPICE proxy too, and point guacd at the local
                // forward. The proxy hop is plain HTTP; the SPICE-over-TLS link
                // is tunnelled transparently inside the proxy CONNECT, so the
                // SPICE server cert still verifies.
                if !jump_hops.is_empty() {
                    let (proxy_host, proxy_port) = parse_host_port(&cfg.proxy, 3128)?;
                    let (mut tuns, proxy_local) =
                        tunnel::start_chain(&jump_hops, &proxy_host, proxy_port)
                            .await
                            .map_err(|e| {
                                SessionError::ValidationError(format!(
                                    "Proxmox SPICE proxy tunnel failed: {e}"
                                ))
                            })?;
                    proxmox_tunnels.append(&mut tuns);
                    tracing::info!(
                        session_id = %session_id,
                        proxy_local = %proxy_local,
                        "Tunnelled Proxmox SPICE proxy through jump host(s)"
                    );
                    cfg.proxy = format!("http://{proxy_local}");
                }

                // Proxmox SPICE is TLS-only: no plaintext port (guacd sends an
                // empty "port" arg whenever tls is set). The one-time ticket is
                // the SPICE password. PVE ships a self-signed cluster cert; when
                // verification is requested, verify against the returned cluster
                // CA + host subject, otherwise skip verification entirely.
                let spice = guacd::SpiceParams {
                    hostname: cfg.host.clone(),
                    port: 0,
                    password: Some(cfg.ticket),
                    username: req.username.clone(),
                    tls: true,
                    tls_port: Some(cfg.tls_port),
                    ca_cert: if verify_tls {
                        checked_spice_ca(Some(cfg.ca_cert))?
                    } else {
                        None
                    },
                    cert_subject: if verify_tls {
                        Some(cfg.host_subject)
                    } else {
                        None
                    },
                    ignore_cert: !verify_tls,
                    proxy: Some(cfg.proxy),
                    color_depth: req.color_depth,
                    width,
                    height,
                    dpi,
                    disable_copy: req.disable_copy.unwrap_or(false),
                    disable_paste: req.disable_paste.unwrap_or(false),
                    enable_audio: false,
                    // Secondary monitors = total requested minus the primary.
                    secondary_monitors: req.max_monitors.unwrap_or(1).saturating_sub(1),
                };

                // `cfg.host` is an opaque PVE routing token, used as the display
                // hostname for the session.
                let hostname = cfg.host;
                let params = guacd::ConnectionParams::Spice(Box::new(spice));
                (
                    params, hostname, username, None, None, None, None, None, None,
                )
            }
            SessionType::Web => {
                let raw_url = req.url.ok_or_else(|| {
                    SessionError::ValidationError("url is required for web sessions".into())
                })?;

                // Step 1: Validate raw URL template (scheme must be http/https)
                let parsed = Url::parse(&raw_url)
                    .map_err(|e| SessionError::ValidationError(format!("invalid URL: {}", e)))?;
                match parsed.scheme() {
                    "http" | "https" => {}
                    s => {
                        return Err(SessionError::ValidationError(format!(
                            "URL scheme '{}' not allowed (must be http or https)",
                            s
                        )))
                    }
                }

                // Step 2: URL-encode and substitute credential placeholders
                let enc_user = urlencoding::encode(req.username.as_deref().unwrap_or(""));
                let enc_pass = urlencoding::encode(req.password.as_deref().unwrap_or(""));
                let url = raw_url
                    .replace("$RUSTGUAC_USERNAME", &enc_user)
                    .replace("$RUSTGUAC_PASSWORD", &enc_pass);

                // Step 3: Re-validate substituted URL
                let parsed = Url::parse(&url).map_err(|e| {
                    SessionError::ValidationError(format!(
                        "URL invalid after credential substitution: {}",
                        e
                    ))
                })?;
                match parsed.scheme() {
                    "http" | "https" => {}
                    s => {
                        return Err(SessionError::ValidationError(format!(
                            "URL scheme '{}' after substitution not allowed",
                            s
                        )))
                    }
                }

                // Every value becomes a host-mode browser rule; an entry
                // saved before 1.17.4 may still hold one that is not a
                // domain name (audit 2027-01, review of P18).
                crate::domain_pattern::check_all(req.allowed_domains.as_deref())
                    .map_err(SessionError::ValidationError)?;

                let url_host = parsed
                    .host_str()
                    .ok_or_else(|| SessionError::ValidationError("URL has no host".into()))?;
                let url_port =
                    parsed
                        .port()
                        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });

                check_session_network(
                    url_host,
                    url_port,
                    &self.config.web_allowed_networks,
                    &jump_hops,
                )
                .await?;

                let choice = crate::web::resolve(
                    &self.config.web,
                    &crate::web::WebRequest {
                        mode: req.web_mode.as_deref(),
                        browser: req.browser.as_deref(),
                        proxy: req.web_proxy.as_deref(),
                        proxy_filter: req.web_proxy_filter,
                    },
                )
                .map_err(SessionError::ValidationError)?;
                if req.login_script.is_some()
                    && choice.browser != crate::config::WebBrowser::Chromium
                {
                    return Err(SessionError::ValidationError(
                        "login scripts need Chromium".into(),
                    ));
                }

                tracing::info!(
                    session_id = %session_id,
                    url = %raw_url,
                    mode = choice.mode.as_str(),
                    browser = choice.browser.as_str(),
                    has_login_script = req.login_script.is_some(),
                    "Creating new web session"
                );
                web_choice = Some(choice);
                web_browser_url = Some(url);

                // Defer browser spawning — we may need to rewrite the URL
                // if jump hosts are configured (tunnel gets set up below).
                // Store a placeholder VNC params with port 0; will be updated
                // after browser spawn.
                let params = guacd::ConnectionParams::Vnc(guacd::VncParams {
                    hostname: crate::internal_addr::INTERNAL_HOST.into(),
                    port: 0, // placeholder — updated after browser spawn
                    username: None,
                    password: None,
                    color_depth: None,
                    width,
                    height,
                    dpi,
                    disable_copy: req.disable_copy.unwrap_or(false),
                    disable_paste: req.disable_paste.unwrap_or(false),
                    // Our own Xvnc can always be resized to the browser.
                    display_resize: true,
                    encodings: None,
                    compress_level: None,
                    quality_level: None,
                    // Local Xvnc — WoL not applicable.
                    wol: guacd::WolParams::default(),
                });
                (
                    params,
                    "localhost".into(),
                    String::new(),
                    Some(raw_url),
                    None, // browser spawned after tunnel setup
                    None,
                    None,
                    None,
                    None,
                )
            }
            SessionType::Vdi => {
                let vdi_cfg = self
                    .config
                    .vdi
                    .as_ref()
                    .filter(|v| v.enabled)
                    .ok_or_else(|| SessionError::VdiError("VDI feature is not enabled".into()))?;

                let vdi = self
                    .vdi_driver
                    .as_ref()
                    .ok_or_else(|| SessionError::VdiError("VDI driver not initialized".into()))?;

                let image = req
                    .container_image
                    .clone()
                    .filter(|s| !s.is_empty())
                    .or_else(|| vdi_cfg.default_image.clone())
                    .ok_or_else(|| {
                        SessionError::ValidationError(if req.fence_all_targets {
                            "no VDI image for an ad-hoc session: the site sets neither \
                             [vdi] default_image nor an allowed_images entry matching the request"
                                .into()
                        } else {
                            "container_image is required for VDI sessions".into()
                        })
                    })?;

                // Check allowed images whitelist
                if !vdi_cfg.allowed_images.is_empty() && !vdi_cfg.allowed_images.contains(&image) {
                    return Err(SessionError::VdiError(format!(
                        "image '{}' is not in the allowed list",
                        image
                    )));
                }

                // Username: per-entry override if set (for images with baked-in
                // accounts that don't honour VDI_USERNAME), otherwise the
                // operator's own account (`vdi_identity`). The account name is
                // also the deterministic container-name suffix, and the
                // container is labelled with its owner, so containers are
                // scoped per-operator. When the override is set the same
                // container is shared by everyone connecting with that entry,
                // which is the desired behaviour for shared baked-in accounts.
                // The username names the container and the home directory
                // under `home_base`, so an override must be a plain name: a
                // `../` here would bind-mount any host directory.
                check_vdi_account_fields(
                    req.container_username.as_deref(),
                    req.container_password.as_deref(),
                )?;
                let db = self.db.as_ref().ok_or_else(|| {
                    SessionError::VdiError("VDI needs the database for account names".into())
                })?;
                let home_base = vdi_cfg.home_base.as_deref().map(std::path::Path::new);
                let identity =
                    vdi_identity(db, req.container_username.as_deref(), &created_by, |name| {
                        home_base.is_some_and(|b| b.join(name).exists())
                    })
                    .map_err(|e| match e {
                        VdiIdentityError::Db(e) => {
                            SessionError::VdiError(format!("could not find the VDI account: {e}"))
                        }
                        VdiIdentityError::UserAccount(name) => {
                            SessionError::ValidationError(format!(
                                "container_username '{name}' is a user's own VDI account; an \
                                 entry may not use it, as it would share that user's home \
                                 directory and desktop"
                            ))
                        }
                    })?;
                if let (Some(left), Some(base)) = (&identity.legacy_home_left, home_base) {
                    tracing::warn!(
                        user = %created_by,
                        account = %identity.username,
                        directory = %base.join(left).display(),
                        "This user's old-style VDI home directory may belong to someone else, so \
                         they got a new account; if it is theirs, move its contents to their new \
                         account's home directory (see docs/vdi.md, Account names)"
                    );
                }
                let vdi_username = identity.username;
                let vdi_password = req
                    .container_password
                    .as_ref()
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .unwrap_or_else(generate_share_token); // 32 hex chars

                // Merge env vars. We still set VDI_USERNAME/VDI_PASSWORD even
                // when the override is in use - that way images which DO read
                // the env vars get the right values, and images which ignore
                // them aren't affected. User-provided env never overrides the
                // core VDI vars.
                let mut env = req.container_env.unwrap_or_default();
                env.insert("VDI_USERNAME".into(), vdi_username.clone());
                env.insert("VDI_PASSWORD".into(), vdi_password.clone());

                // Resolve resource limits: entry overrides > config defaults
                let cpu_limit = req.container_cpu_limit.unwrap_or(vdi_cfg.default_cpu_limit);
                let memory_limit_mb = req
                    .container_memory_limit
                    .unwrap_or(vdi_cfg.default_memory_limit);

                let spec = crate::vdi::ContainerSpec {
                    image: image.clone(),
                    username: vdi_username.clone(),
                    password: vdi_password.clone(),
                    cpu_limit,
                    memory_limit: memory_limit_mb * 1024 * 1024, // MB to bytes
                    env,
                    home_base: vdi_cfg.home_base.clone(),
                    entry_key: req.address_book_entry.clone(),
                    idle_timeout_mins: req.container_idle_timeout_mins,
                    owner: identity.owner,
                    adopt_unlabeled: identity.adopt_unlabeled,
                };

                tracing::info!(
                    session_id = %session_id,
                    image = %image,
                    username = %vdi_username,
                    "Creating VDI session"
                );

                let info = vdi
                    .start_or_reuse(&spec)
                    .await
                    .map_err(|e| SessionError::VdiError(e.to_string()))?;

                // Clear stale VDI thumbnail now that the driver has resolved
                // the deterministic container name.
                let stale_thumb = self.vdi_thumbnail_path(&info.container_name);
                let _ = std::fs::remove_file(&stale_thumb);

                if info.reused {
                    tracing::info!(
                        session_id = %session_id,
                        container_id = %info.container_id,
                        "Reusing existing VDI container"
                    );
                }

                let params = guacd::ConnectionParams::Rdp(Box::new(guacd::RdpParams {
                    hostname: info.rdp_host,
                    port: info.rdp_port,
                    username: vdi_username.clone(),
                    password: Some(vdi_password),
                    domain: None,
                    gateway_hostname: None,
                    gateway_port: None,
                    gateway_username: None,
                    gateway_password: None,
                    gateway_domain: None,
                    load_balance_info: None,
                    security: None,
                    server_layout: req.server_layout.clone(),
                    width,
                    height,
                    dpi,
                    ignore_cert: true,
                    enable_drive: false,
                    enable_printing: false,
                    create_drive_path: false,
                    drive_path: None,
                    drive_name: String::new(),
                    printer_name: "rustguac".to_string(),
                    disable_download: true,
                    disable_upload: true,
                    auth_pkg: None,
                    kdc_url: None,
                    kerberos_cache: None,
                    remote_app: None,
                    remote_app_dir: None,
                    remote_app_args: None,
                    disable_copy: req.disable_copy.unwrap_or(false),
                    disable_paste: req.disable_paste.unwrap_or(false),
                    enable_gfx: true,
                    console: false,
                    resize_method: None,
                    enable_desktop_composition: true,
                    enable_wallpaper: false,
                    enable_theming: false,
                    enable_full_window_drag: false,
                    force_lossless: false,
                    enable_h264: true,
                    secondary_monitors: req.max_monitors.unwrap_or(1).saturating_sub(1),
                    // VDI container on the Docker host — WoL not applicable.
                    wol: guacd::WolParams::default(),
                }));
                (
                    params,
                    image,
                    vdi_username,
                    None,
                    None,
                    None,
                    None,
                    Some(info.container_id),
                    Some(info.container_name),
                )
            }
        };

        // Set up SSH tunnel chain if jump hosts are configured.
        // For SSH/RDP/VNC: overrides hostname/port in conn_params so guacd
        // connects to the local tunnel listener instead of the real target.
        // For Web: tunnels to the URL's host:port and rewrites the browser URL.
        // Proxmox is excluded: it tunnels its own PVE API + SPICE-proxy hops
        // in-branch (the routing token / proxy field don't fit this rewrite).
        let is_web = url.is_some() && web_session.is_none();
        let is_proxmox = matches!(req.session_type, SessionType::Proxmox);
        // A browser kept from this user's last session on the entry, made
        // from the same request: reconnect to it (tunnels and all) instead
        // of starting another.
        let mut kept_browser = match keep_key.as_deref() {
            Some(key) if is_web => self.web.take_kept(key, &reuse_fingerprint).await,
            _ => None,
        };
        let ssh_tunnels = if !jump_hops.is_empty() && !is_proxmox && kept_browser.is_none() {
            let (target_host, target_port) = if is_web {
                // Web session: tunnel to the URL's host:port
                let parsed = Url::parse(url.as_ref().unwrap())
                    .map_err(|e| SessionError::ValidationError(format!("invalid URL: {}", e)))?;
                let host = parsed.host_str().unwrap_or("localhost").to_string();
                let port = parsed.port_or_known_default().unwrap_or(80);
                (host, port)
            } else {
                match &conn_params {
                    guacd::ConnectionParams::Ssh(p) => (p.hostname.clone(), p.port),
                    guacd::ConnectionParams::Rdp(p) => (p.hostname.clone(), p.port),
                    guacd::ConnectionParams::Vnc(p) => (p.hostname.clone(), p.port),
                    // Tunnel the port guacd would dial (tls_port for TLS SPICE).
                    guacd::ConnectionParams::Spice(p) => (p.hostname.clone(), p.dial_port()),
                }
            };

            let (tunnels, final_addr) = tunnel::start_chain(&jump_hops, &target_host, target_port)
                .await
                .map_err(|e| SessionError::ValidationError(format!("SSH tunnel failed: {}", e)))?;

            if !is_web {
                // Override connection params to point at the final tunnel endpoint
                match &mut conn_params {
                    guacd::ConnectionParams::Ssh(p) => {
                        p.hostname = final_addr.ip().to_string();
                        p.port = final_addr.port();
                    }
                    guacd::ConnectionParams::Rdp(p) => {
                        // guacd now dials loopback, so FreeRDP validates the
                        // server's TLS cert against "127.0.0.1" and derives any
                        // NLA SPN from it (TERMSRV/127.0.0.1). Neither matches
                        // the real host, and RDP exposes no cert-name or SPN
                        // override, so warn rather than fail obscurely later.
                        if !p.ignore_cert {
                            tracing::warn!(
                                real_host = %p.hostname,
                                tunnel_addr = %final_addr,
                                "Tunnelled RDP with certificate checking on — FreeRDP will \
                                 validate against the tunnel's loopback address, not the real \
                                 host, and may reject it. Enable \"ignore certificate\" on this \
                                 entry if the connection fails on a certificate name mismatch."
                            );
                        }
                        if p.auth_pkg.as_deref() == Some("kerberos") {
                            tracing::warn!(
                                real_host = %p.hostname,
                                "Tunnelled RDP with auth-pkg=kerberos — the SPN is built from \
                                 the tunnel's loopback address, so Kerberos will not find a \
                                 matching principal. Use negotiate or ntlm through a jump host."
                            );
                        }
                        p.hostname = final_addr.ip().to_string();
                        p.port = final_addr.port();
                    }
                    guacd::ConnectionParams::Vnc(p) => {
                        p.hostname = final_addr.ip().to_string();
                        p.port = final_addr.port();
                    }
                    guacd::ConnectionParams::Spice(p) => {
                        p.hostname = final_addr.ip().to_string();
                        // Rewrite the port guacd actually dials. Cert-subject
                        // verification still holds (the server presents the same
                        // cert regardless of the tunnel).
                        if p.tls {
                            p.tls_port = Some(final_addr.port());
                        } else {
                            p.port = final_addr.port();
                        }
                    }
                }
            }

            let hop_names: Vec<&str> = jump_hops.iter().map(|h| h.hostname.as_str()).collect();
            tracing::info!(
                session_id = %session_id,
                final_addr = %final_addr,
                hops = ?hop_names,
                "SSH tunnel chain established ({} hops)",
                tunnels.len()
            );

            Some((tunnels, final_addr))
        } else {
            None
        };

        // For web sessions, spawn the browser now (after tunnels are set up).
        // Host mode: a tunnel means rewriting the URL to the tunnel's local
        // end. Container mode keeps the URL; its proxy sends the URL's
        // host:port into the tunnel.
        let mut kept_tunnels = Vec::new();
        let web_reused = kept_browser.is_some();
        let web_started_at = kept_browser.as_ref().map(|k| k.started_at);
        if let Some(kept) = kept_browser.take() {
            let vnc_port = kept.session.vnc_port();
            tracing::info!(
                session_id = %session_id,
                vnc_port,
                mode = kept.session.mode().as_str(),
                "Reconnecting to the browser kept from the last session"
            );
            width = kept.width;
            height = kept.height;
            if let guacd::ConnectionParams::Vnc(ref mut p) = conn_params {
                p.port = vnc_port;
            }
            kept_tunnels = kept.tunnels;
            web_session = Some(kept.session);
        } else if is_web {
            let choice = web_choice
                .as_ref()
                .expect("web sessions settle their mode before this");
            let original_url = web_browser_url
                .as_ref()
                .expect("web sessions fill in their URL before this");
            let host_mode = choice.mode == crate::config::WebMode::Host;
            let mut tunnel_map = HashMap::new();
            let host_tunnel = match ssh_tunnels {
                Some((_, final_addr)) if host_mode => Some(final_addr),
                _ => None,
            };
            let browser_url = match ssh_tunnels {
                Some((_, ref final_addr)) if host_mode => {
                    let parsed = Url::parse(original_url).unwrap();
                    let scheme = parsed.scheme();
                    let path_and_query = if let Some(q) = parsed.query() {
                        format!("{}?{}", parsed.path(), q)
                    } else {
                        parsed.path().to_string()
                    };
                    let rewritten = format!("{}://{}{}", scheme, final_addr, path_and_query,);
                    tracing::info!(
                        session_id = %session_id,
                        tunnel = %final_addr,
                        "Rewrote web session URL to use SSH tunnel"
                    );
                    rewritten
                }
                Some((_, ref final_addr)) => {
                    let parsed = Url::parse(original_url).unwrap();
                    if let Some(host) = parsed.host_str() {
                        let port = parsed.port_or_known_default().unwrap_or(80);
                        let host = host
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .to_ascii_lowercase();
                        tunnel_map.insert((host, port), *final_addr);
                    }
                    original_url.clone()
                }
                None => original_url.clone(),
            };

            let need_cdp = req.login_script.is_some();

            // Parse autofill credentials JSON and substitute placeholders
            let autofill_creds = parse_autofill_credentials(
                req.autofill.as_deref(),
                req.username.as_deref(),
                req.password.as_deref(),
            );

            let sid = session_id.to_string();
            let browser = self
                .web
                .spawn(
                    choice,
                    &crate::web::SpawnSpec {
                        session_id: &sid,
                        url: &browser_url,
                        width,
                        height,
                        need_cdp,
                        autofill: autofill_creds.as_deref(),
                        allowed_domains: req.allowed_domains.as_deref(),
                        policy: req.web_policy.as_ref(),
                        tunnels: tunnel_map,
                        host_tunnel,
                    },
                )
                .await
                .map_err(SessionError::BrowserSpawn)?;

            let vnc_port = browser.vnc_port();
            tracing::info!(
                session_id = %session_id,
                vnc_port = %vnc_port,
                mode = browser.mode().as_str(),
                "Browser ready, connecting guacd via VNC"
            );

            // Update the VNC params with the actual port
            if let guacd::ConnectionParams::Vnc(ref mut p) = conn_params {
                p.port = vnc_port;
            }
            web_session = Some(browser);
        }

        let mut ssh_tunnels = ssh_tunnels.map(|(t, _)| t).unwrap_or_default();
        ssh_tunnels.append(&mut kept_tunnels);
        // Fold in any tunnels the Proxmox branch established in-branch.
        ssh_tunnels.append(&mut proxmox_tunnels);

        // For ephemeral keypair sessions, defer the guacd connection until
        // the user dismisses the banner (i.e. when the WebSocket connects).
        // This gives the user time to copy the public key and add it to
        // authorized_keys before guacd attempts SSH authentication.
        let deferred = banner_override.is_some();

        let (guacd_stream, connection_id, deferred_params) = if deferred {
            tracing::info!(
                session_id = %session_id,
                "Deferring guacd connection (ephemeral keypair — waiting for user to add public key)"
            );
            (None, String::new(), Some((conn_params, timezone)))
        } else {
            // Connect to guacd and perform handshake
            let handshake_result = guacd::connect_and_handshake(
                &self.config.guacd_addr,
                &conn_params,
                timezone.as_deref(),
                self.guacd_tls.as_ref(),
            )
            .await;

            // If handshake fails, clean up browser processes
            let (stream, connection_id) = match handshake_result {
                Ok(result) => result,
                Err(e) => {
                    if let Some(mut ws) = web_session {
                        self.web.kill(&mut ws).await;
                    }
                    if let Some(path) = session_drive_path.as_ref() {
                        drive::cleanup_session_dir(path.clone(), session_id, 0).await;
                    }
                    tracing::error!(session_id = %session_id, error = %e, "Failed to connect to guacd");
                    return Err(SessionError::GuacdConnection(e.to_string()));
                }
            };

            tracing::info!(
                session_id = %session_id,
                connection_id = %connection_id,
                "guacd connection established"
            );
            (Some(stream), connection_id, None)
        };

        let recording_enabled = recording_enabled_for(req.enable_recording, &self.config);

        // Spawn login script if configured (web sessions with CDP port)
        // Not again for a kept browser: it is already where the script left it.
        let login_script_handle = if web_reused {
            None
        } else if let (Some(ref script), Some(ref bs)) = (&req.login_script, &web_session) {
            if let Some(cdp_port) = bs.cdp_port() {
                match self.web.host_manager().run_login_script(
                    script,
                    bs.display(),
                    bs.cdp_host(),
                    cdp_port,
                    web_browser_url.as_deref().unwrap_or(""),
                    req.username.as_deref(),
                    req.password.as_deref(),
                    &session_id.to_string(),
                ) {
                    Ok(handle) => Some(handle),
                    Err(e) => {
                        tracing::warn!(
                            session_id = %session_id,
                            error = %e,
                            "Login script failed to start (session continues)"
                        );
                        None
                    }
                }
            } else {
                tracing::warn!(
                    session_id = %session_id,
                    "Login script configured but no CDP port allocated"
                );
                None
            }
        } else {
            None
        };

        // Gate:
        //  - If the request explicitly sets allow_sharing, honour it.
        //  - Otherwise: entry-derived sessions default off (admin opt-in
        //    per entry via allow_sharing), ad-hoc sessions default on
        //    (preserves the long-standing API-key session-creation
        //    behaviour where share_url is expected in the response).
        let share_allowed = req
            .allow_sharing
            .unwrap_or(req.address_book_entry.is_none());

        let drive_cfg = drive::drive_config_or_default(&self.config.drive);
        let file_manager_enabled = match &req.session_type {
            SessionType::Ssh => {
                drive::is_drive_enabled(&self.config.drive, req.enable_drive)
                    && (drive_cfg.allow_download || drive_cfg.allow_upload)
            }
            SessionType::Rdp => {
                drive::is_drive_enabled(&self.config.drive, req.enable_drive)
                    && session_drive_path.is_some()
                    && (drive_cfg.allow_download || drive_cfg.allow_upload)
            }
            _ => true,
        };

        let session = Session {
            id: session_id,
            session_type: req.session_type,
            status: SessionStatus::Pending,
            created_at: Utc::now(),
            hostname,
            username,
            url,
            banner: banner_override.or(req.banner),
            guacd_stream,
            connection_id,
            share_token: generate_share_token(),
            share_token_ro: generate_share_token(),
            width,
            height,
            active_connections: 0,
            created_by,
            cancel: CancellationToken::new(),
            web_session,
            deferred_params,
            drive_path: session_drive_path,
            tunnels: ssh_tunnels,
            container_id,
            container_name,
            recording_enabled,
            address_book_entry: req.address_book_entry,
            address_book_folder: req.address_book_folder,
            address_book_protocol: req.address_book_protocol,
            entry_display_name: req.entry_display_name,
            max_recordings: req.max_recordings,
            login_script_handle,
            shadow_tokens: Vec::new(),
            share_allowed,
            fullscreen_on_connect: req.fullscreen_on_connect.unwrap_or(false),
            reuse_fingerprint,
            keep_key,
            web_started_at,
            autohide_side_tabs: req.autohide_side_tabs.unwrap_or(false),
            file_manager_enabled,
            printing_enabled,
            printing_method,
            first_connected: None,
            joiner_recordings: 0,
            live_recordings: Vec::new(),
        };

        let info = session.info();
        let session = Arc::new(Mutex::new(session));

        self.sessions
            .write()
            .await
            .insert(session_id, session.clone());

        // Record in session history
        if let Some(ref db) = self.db {
            let st = format!("{:?}", info.session_type).to_lowercase();
            if let Err(e) = crate::db::insert_session_history(
                db,
                &session_id.to_string(),
                &st,
                &info.hostname,
                None,
                &info.username,
                &info.created_by,
                info.address_book_entry.as_deref(),
                info.address_book_folder.as_deref(),
                info.entry_display_name.as_deref(),
            ) {
                tracing::warn!(session_id = %session_id, error = %e, "Failed to record session history");
            }
        }

        // Spawn timeout task for pending sessions
        let sessions_ref = Arc::clone(&self.sessions);
        let browser_mgr = Arc::clone(&self.web);
        let timeout_secs = self.config.session_pending_timeout_secs;
        let (cleanup_on_close, retention_secs) = drive_cleanup_settings(&self.config.drive);
        tokio::spawn(async move {
            time::sleep(time::Duration::from_secs(timeout_secs)).await;
            let sessions_read = sessions_ref.read().await;
            if let Some(session) = sessions_read.get(&session_id) {
                let mut session = session.lock().await;
                if session.status == SessionStatus::Pending {
                    tracing::warn!(session_id = %session_id, "Session expired (no browser connected)");
                    session.status = SessionStatus::Expired;
                    session.guacd_stream = None;
                    cleanup_browser(&browser_mgr, &mut session, cleanup_on_close, retention_secs)
                        .await;
                }
            }
        });

        Ok(info)
    }

    /// List all sessions.
    pub async fn list_sessions(&self) -> Vec<SessionInfo> {
        let kept = self.web.kept_until().await;
        let sessions = self.sessions.read().await;
        let mut result = Vec::new();
        for session in sessions.values() {
            let session = session.lock().await;
            let mut info = session.info();
            info.browser_kept_until = kept.get(&session.id.to_string()).copied();
            result.push(info);
        }
        result
    }

    /// How long after creation a Pending session is offered to a repeat
    /// Connect instead of a fresh one. Short on purpose: an older Pending
    /// one, whose guacd may since have gone away, is left to the
    /// pending-timeout reaper.
    pub const REUSABLE_PENDING_SECS: i64 = 15;

    /// Find a live session this user can be sent back to instead of opening a
    /// fresh one for the same address-book entry. Reusing a `Pending` session
    /// (guacd connected, owner never attached) stops repeat Connect clicks from
    /// piling up orphans; only a Pending session is reusable, since an owner
    /// connection consumes the guacd stream and cannot be re-owned.
    ///
    /// `reuse_fingerprint` is `CreateSessionRequest::reuse_fingerprint()`
    /// of the fully built request, so a session is only reused by a request
    /// that would connect to the same target with the same credentials. A
    /// retry with a different password, key or domain (a mistyped prompt)
    /// never gets the old session, which still holds the old credentials.
    pub async fn find_reusable_session(
        &self,
        created_by: &str,
        entry_key: &str,
        reuse_fingerprint: &str,
    ) -> Option<SessionInfo> {
        let sessions = self.sessions.read().await;
        for session in sessions.values() {
            let s = session.lock().await;
            if s.status == SessionStatus::Pending
                && s.guacd_stream.is_some()
                && s.created_by == created_by
                && s.address_book_entry.as_deref() == Some(entry_key)
                && s.reuse_fingerprint == reuse_fingerprint
                && (Utc::now() - s.created_at).num_seconds() < Self::REUSABLE_PENDING_SECS
            {
                return Some(s.info());
            }
        }
        None
    }

    /// Get a specific session's info.
    pub async fn get_session(&self, id: Uuid) -> Option<SessionInfo> {
        let sessions = self.sessions.read().await;
        let session = sessions.get(&id)?;
        let session = session.lock().await;
        Some(session.info())
    }

    /// Return the session properties used to select client-page CSP policy:
    /// fullscreen framing setting, whether it came from an address-book
    /// entry, and whether print-dialog frame access is required.
    pub async fn get_session_client_csp_flags(&self, id: Uuid) -> Option<(bool, bool, bool)> {
        let sessions = self.sessions.read().await;
        let session = sessions.get(&id)?;
        let session = session.lock().await;
        Some((
            session.fullscreen_on_connect,
            session.address_book_entry.is_some(),
            session.printing_enabled
                && session.printing_method == Some(crate::config::RdpPrintingMethod::TriggerPrint),
        ))
    }

    /// Take the guacd stream from a session (for the owner/first WebSocket connection).
    /// Transitions the session to Active. Returns the stream and a cancellation token.
    /// For deferred connections (ephemeral keypair), connects to guacd here.
    pub async fn take_guacd_stream(&self, id: Uuid) -> Option<(GuacdStream, CancellationToken)> {
        let sessions = self.sessions.read().await;
        let session_arc = sessions.get(&id)?;
        let mut session = session_arc.lock().await;
        if session.status != SessionStatus::Pending {
            return None;
        }

        // If this is a deferred connection, connect to guacd now
        if let Some((params, timezone)) = session.deferred_params.take() {
            tracing::info!(session_id = %id, "Establishing deferred guacd connection");
            match guacd::connect_and_handshake(
                &self.config.guacd_addr,
                &params,
                timezone.as_deref(),
                self.guacd_tls.as_ref(),
            )
            .await
            {
                Ok((stream, connection_id)) => {
                    tracing::info!(
                        session_id = %id,
                        connection_id = %connection_id,
                        "Deferred guacd connection established"
                    );
                    session.guacd_stream = Some(stream);
                    session.connection_id = connection_id;
                }
                Err(e) => {
                    tracing::error!(session_id = %id, error = %e, "Deferred guacd connection failed");
                    session.status = SessionStatus::Error;
                    return None;
                }
            }
        }

        let stream = session.guacd_stream.take()?;
        let cancel = session.cancel.clone();
        session.status = SessionStatus::Active;
        session.active_connections += 1;
        session.first_connected = Some(std::time::Instant::now());
        tracing::info!(session_id = %id, "Session now active (owner connected)");
        Some((stream, cancel))
    }

    /// Join an active session by opening a new guacd connection.
    /// Returns a new GuacdStream and the session's cancellation token.
    /// A `read_only` join sees the session but guacd ignores its input.
    pub async fn join_session(
        &self,
        id: Uuid,
        read_only: bool,
    ) -> Result<(GuacdStream, CancellationToken), SessionError> {
        let (connection_id, width, height, cancel) = {
            let sessions = self.sessions.read().await;
            let session = sessions.get(&id).ok_or(SessionError::NotFound)?;
            let session = session.lock().await;
            if session.status != SessionStatus::Active {
                return Err(SessionError::NotActive);
            }
            (
                session.connection_id.clone(),
                session.width,
                session.height,
                session.cancel.clone(),
            )
        };

        let stream = guacd::join_connection(
            &self.config.guacd_addr,
            &connection_id,
            width,
            height,
            96,
            read_only,
            self.guacd_tls.as_ref(),
        )
        .await
        .map_err(|e| {
            tracing::error!(session_id = %id, error = %e, "Failed to join guacd session");
            SessionError::GuacdConnection(e.to_string())
        })?;

        // Increment active connections
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(&id) {
            let mut session = session.lock().await;
            session.active_connections += 1;
        }

        tracing::info!(session_id = %id, read_only, "Viewer joined session");
        Ok((stream, cancel))
    }

    /// Validate a share-or-shadow token for a session (constant-time
    /// comparison). Returns which kind of token matched so callers can
    /// audit shadow uses; returns `Invalid` if neither matches or the
    /// session is unknown.
    pub async fn validate_share_token(&self, id: Uuid, token: &str) -> ShareTokenValidation {
        let sessions = self.sessions.read().await;
        let Some(session) = sessions.get(&id) else {
            return ShareTokenValidation::Invalid;
        };
        let session = session.lock().await;
        check_share_token_match(
            &session.share_token,
            &session.share_token_ro,
            &session.shadow_tokens,
            token,
            Utc::now(),
        )
    }

    /// Mint a new short-lived (10 min) shadow token for a session.
    /// Returns the raw token (hand to admin once) and its expiry.
    /// Expired tokens on the session are pruned on mint.
    ///
    /// Refuses a session whose owner has not connected yet. The WebSocket
    /// handler hands a pending session's stream to whoever connects first,
    /// before any token is looked at, so a shadow link to a pending session
    /// would make the admin its owner and lock the real owner out.
    pub async fn mint_shadow_token(
        &self,
        id: Uuid,
        issued_by: &str,
        read_only: bool,
    ) -> Result<(String, DateTime<Utc>), SessionError> {
        use sha2::{Digest, Sha256};
        let sessions = self.sessions.read().await;
        let session = sessions.get(&id).ok_or(SessionError::NotFound)?;
        let mut session = session.lock().await;
        if session.status != SessionStatus::Active {
            return Err(SessionError::NotActive);
        }

        let now = Utc::now();
        session.shadow_tokens.retain(|t| t.expires_at > now);

        let mut rng = rand::rng();
        let bytes: [u8; 16] = rng.random();
        let raw = hex::encode(bytes);
        let hash = hex::encode(Sha256::digest(raw.as_bytes()));
        let expires_at = now + chrono::Duration::minutes(10);
        session.shadow_tokens.push(ShadowToken {
            token_hash: hash,
            issued_by: issued_by.to_string(),
            expires_at,
            read_only,
        });
        Ok((raw, expires_at))
    }

    /// Decrement active connection count when a WebSocket disconnects.
    pub async fn disconnect_viewer(&self, id: Uuid) {
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(&id) {
            let mut session = session.lock().await;
            session.active_connections = session.active_connections.saturating_sub(1);
        }
    }

    /// Mark a session as completed. `viewer_left`: it ended because the
    /// viewer disconnected rather than the remote end closing, so a web
    /// session's browser is kept for a reconnect (`[web] idle_timeout_mins`).
    pub async fn complete_session(&self, id: Uuid, viewer_left: bool) {
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(&id) {
            let mut session = session.lock().await;
            if session.status == SessionStatus::Active {
                session.status = SessionStatus::Completed;
                if viewer_left && !self.is_shutting_down() && self.web.keep_for().is_some() {
                    keep_browser(&self.web, &mut session).await;
                }
                let (c, r) = drive_cleanup_settings(&self.config.drive);
                cleanup_browser(&self.web, &mut session, c, r).await;
                tracing::info!(session_id = %id, "Session completed");
            }
        }
    }

    /// Mark a session as errored.
    pub async fn error_session(&self, id: Uuid) {
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(&id) {
            let mut session = session.lock().await;
            session.status = SessionStatus::Error;
            session.guacd_stream = None;
            let (c, r) = drive_cleanup_settings(&self.config.drive);
            cleanup_browser(&self.web, &mut session, c, r).await;
        }
    }

    /// Record session end in history table.
    pub fn end_session_history(&self, id: Uuid, status: &str, duration_secs: u64, recording: bool) {
        if let Some(ref db) = self.db {
            let rec_file = if recording {
                Some(format!("{}.guac", id))
            } else {
                None
            };
            if let Err(e) = crate::db::end_session_history(
                db,
                &id.to_string(),
                status,
                duration_secs,
                rec_file.as_deref(),
            ) {
                tracing::warn!(session_id = %id, error = %e, "Failed to update session history");
            }
        }
    }

    /// Check if a session is in Pending status (owner not yet connected).
    pub async fn is_session_pending(&self, id: Uuid) -> bool {
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(&id) {
            let session = session.lock().await;
            session.status == SessionStatus::Pending
        } else {
            false
        }
    }

    /// Get the creator of a session.
    pub async fn get_session_creator(&self, id: Uuid) -> Option<String> {
        let sessions = self.sessions.read().await;
        let session = sessions.get(&id)?;
        let session = session.lock().await;
        Some(session.created_by.clone())
    }

    /// Get session type and container metadata for a session (used for VDI cleanup).
    pub async fn get_vdi_info(
        &self,
        id: Uuid,
    ) -> Option<(SessionType, Option<String>, Option<String>)> {
        let sessions = self.sessions.read().await;
        let session = sessions.get(&id)?;
        let session = session.lock().await;
        Some((
            session.session_type.clone(),
            session.container_id.clone(),
            session.container_name.clone(),
        ))
    }

    /// Stop and remove the VDI container for a session.
    pub async fn stop_vdi_container(&self, id: Uuid) {
        let container_id = {
            let sessions = self.sessions.read().await;
            let session = sessions.get(&id);
            if let Some(session) = session {
                let mut session = session.lock().await;
                session.container_id.take()
            } else {
                None
            }
        };

        if let Some(cid) = container_id {
            if let Some(ref vdi) = self.vdi_driver {
                tracing::info!(session_id = %id, container_id = %cid, "Stopping VDI container (session ended by server)");
                if let Err(e) = vdi.stop_container(&cid).await {
                    tracing::warn!(container_id = %cid, "Failed to stop VDI container: {}", e);
                }
            }
        }
    }

    /// Terminate a session. Cancels all active proxy connections.
    pub async fn delete_session(&self, id: Uuid) -> bool {
        let mut sessions = self.sessions.write().await;
        if let Some(session) = sessions.remove(&id) {
            let mut session = session.lock().await;
            session.cancel.cancel();
            session.status = SessionStatus::Completed;
            session.guacd_stream = None;
            let (c, r) = drive_cleanup_settings(&self.config.drive);
            cleanup_browser(&self.web, &mut session, c, r).await;
            // Ending a web session that already disconnected also ends the
            // browser it left kept for a reconnect.
            self.web.discard_kept_from(&id.to_string()).await;
            tracing::info!(session_id = %id, "Session terminated by API");
            true
        } else {
            false
        }
    }

    /// Reap active sessions that have exceeded the max duration.
    /// Returns the number of sessions reaped.
    pub async fn reap_expired_sessions(&self) -> usize {
        // 0 means no limit (#388), not "every session has already expired".
        if self.config.session_max_duration_secs == 0 {
            return 0;
        }
        let max_duration = std::time::Duration::from_secs(self.config.session_max_duration_secs);
        let now = Utc::now();
        let mut to_delete = Vec::new();

        {
            let sessions = self.sessions.read().await;
            for (id, session) in sessions.iter() {
                let session = session.lock().await;
                if session.status == SessionStatus::Active
                    || session.status == SessionStatus::Pending
                {
                    let age = now.signed_duration_since(
                        session.web_started_at.unwrap_or(session.created_at),
                    );
                    if age.to_std().unwrap_or_default() > max_duration {
                        to_delete.push(*id);
                    }
                }
            }
        }

        let count = to_delete.len();
        for id in to_delete {
            tracing::warn!(session_id = %id, "Reaping session (exceeded max duration)");
            self.delete_session(id).await;
        }
        count
    }

    /// Remove sessions in terminal states (Completed, Error, Expired) that have
    /// been in that state longer than the configured cleanup delay. The session
    /// history in SQLite is not affected — this only frees in-memory state.
    pub async fn reap_completed_sessions(&self) -> usize {
        let delay = std::time::Duration::from_secs(self.config.session_cleanup_delay_secs);
        let now = Utc::now();
        let mut to_remove = Vec::new();
        // An ended web session whose browser is kept stays listed, so its
        // owner can still see it and end it.
        let kept = self.web.kept_until().await;

        {
            let sessions = self.sessions.read().await;
            for (id, session) in sessions.iter() {
                let session = session.lock().await;
                if kept.contains_key(&id.to_string()) {
                    continue;
                }
                match session.status {
                    SessionStatus::Completed | SessionStatus::Error | SessionStatus::Expired => {
                        let age = now.signed_duration_since(session.created_at);
                        if age.to_std().unwrap_or_default() > delay {
                            to_remove.push(*id);
                        }
                    }
                    _ => {}
                }
            }
        }

        if !to_remove.is_empty() {
            let mut sessions = self.sessions.write().await;
            for id in &to_remove {
                sessions.remove(id);
            }
        }

        to_remove.len()
    }

    /// The identity owner key of `who` (`db::identity_owner`): their
    /// identity key, with the `#<suffix>` of a user who reused a deleted
    /// identity. Without a database (some tests), the identity key alone.
    /// A database error gives a key no user has, so nothing matches it.
    pub fn identity_owner(&self, who: &str) -> String {
        match &self.db {
            Some(db) => crate::db::identity_owner(db, who).unwrap_or_else(|e| {
                tracing::warn!("identity owner lookup failed: {e}");
                format!("{}#unknown", crate::identity::key(who))
            }),
            None => crate::identity::key(who),
        }
    }

    pub fn recording_path(&self) -> &std::path::Path {
        self.config.effective_recording_path()
    }

    /// Recording paths of sessions that are still live. Their `.guac` files may
    /// be open for writing by the recording tee, so rotation must never delete
    /// them (unlinking an open recording loses the in-progress capture and
    /// frees no disk space). Names follow the tee's `<recording_dir>/<id>.guac`
    /// convention (see `websocket.rs`).
    pub async fn active_recording_paths(&self) -> std::collections::HashSet<std::path::PathBuf> {
        let dir = self.recording_path();
        let sessions = self.sessions.read().await;
        let mut paths: std::collections::HashSet<_> = sessions
            .keys()
            .map(|id| dir.join(format!("{}.guac", id)))
            .collect();
        for session in sessions.values() {
            paths.extend(session.lock().await.live_recordings.iter().cloned());
        }
        paths
    }

    /// Start a recording for a share-link or shadow joiner with control of
    /// session `id`: `<id>.<n>.guac` beside the owner's `<id>.guac`, kept
    /// from rotation until `end_joiner_recording`. A joiner keeps a session
    /// running after its owner leaves, and the owner's recording ends with
    /// the owner's connection, so without this what a joiner did was never
    /// recorded (audit 2027-01, P19). guacd sends a joining user the whole
    /// display first, so the file plays back on its own.
    pub async fn begin_joiner_recording(&self, id: Uuid) -> Option<std::path::PathBuf> {
        let sessions = self.sessions.read().await;
        let mut session = sessions.get(&id)?.lock().await;
        if !session.recording_enabled {
            return None;
        }
        session.joiner_recordings += 1;
        let path = self
            .recording_path()
            .join(format!("{}.{}.guac", id, session.joiner_recordings));
        session.live_recordings.push(path.clone());
        Some(path)
    }

    /// The joiner recording at `path` is closed.
    pub async fn end_joiner_recording(&self, id: Uuid, path: &std::path::Path) {
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(&id) {
            session.lock().await.live_recordings.retain(|p| p != path);
        }
    }

    /// Count a joiner (share link or shadow, read-only included) in the
    /// session's history row.
    pub fn note_joiner(&self, id: Uuid) {
        if let Some(ref db) = self.db {
            if let Err(e) = crate::db::note_session_joiner(db, &id.to_string()) {
                tracing::warn!(session_id = %id, error = %e, "Failed to count a joiner in session history");
            }
        }
    }

    /// Seconds since the owner first connected, for the session history.
    pub async fn connected_secs(&self, id: Uuid) -> Option<u64> {
        let sessions = self.sessions.read().await;
        let session = sessions.get(&id)?.lock().await;
        session.first_connected.map(|t| t.elapsed().as_secs())
    }

    /// Path to the thumbnails directory (under recording_path).
    pub fn thumbnails_dir(&self) -> std::path::PathBuf {
        self.config.effective_recording_path().join("thumbnails")
    }

    /// Path to a specific session's thumbnail file.
    pub fn thumbnail_path(&self, session_id: Uuid) -> std::path::PathBuf {
        self.thumbnails_dir().join(format!("{}.jpg", session_id))
    }

    /// Path to a VDI container's thumbnail (persists across sessions).
    pub fn vdi_thumbnail_path(&self, container_name: &str) -> std::path::PathBuf {
        self.thumbnails_dir()
            .join(format!("vdi-{}.jpg", container_name))
    }

    /// Check if recording is enabled for a given session.
    pub async fn is_recording_enabled(&self, id: Uuid) -> bool {
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(&id) {
            let session = session.lock().await;
            session.recording_enabled
        } else {
            false
        }
    }

    /// Get recording metadata for a session (address_book_entry, max_recordings).
    pub async fn get_recording_meta(&self, id: Uuid) -> Option<(Option<String>, Option<u32>)> {
        let sessions = self.sessions.read().await;
        let session = sessions.get(&id)?;
        let session = session.lock().await;
        Some((session.address_book_entry.clone(), session.max_recordings))
    }

    /// Check if any active session references the given Docker container ID.
    pub async fn has_active_vdi_session(&self, container_id: &str) -> bool {
        let sessions = self.sessions.read().await;
        for session in sessions.values() {
            let session = session.lock().await;
            if session.container_id.as_deref() == Some(container_id)
                && (session.status == SessionStatus::Active
                    || session.status == SessionStatus::Pending)
            {
                return true;
            }
        }
        false
    }

    pub fn session_max_duration_secs(&self) -> u64 {
        self.config.session_max_duration_secs
    }

    pub fn recording_config(&self) -> crate::config::RecordingConfig {
        self.config.recording_config()
    }
}

/// Default typescript filename template when `[recording].typescript_name`
/// is unset. Produces audit-friendly per-session names (#159).
const DEFAULT_TYPESCRIPT_NAME: &str = "{connection}-{user}-{date}-{time}";

/// Expand rustguac's brace tokens in a typescript filename template (#159).
///
/// guacd uses the typescript name verbatim (it appends a numeric suffix
/// only to avoid clobbering an existing file), so rustguac does this
/// substitution itself to produce audit-friendly, per-session filenames
/// like `coreswitch01-alice-20260610-143022`. Every substituted value is
/// sanitised to `[A-Za-z0-9_-]`, so the result is always a safe basename:
/// no path separators, no traversal, no surprises from OIDC usernames or
/// free-text entry names.
///
/// Tokens: `{user}`, `{connection}`, `{host}`, `{date}` (UTC YYYYMMDD),
/// `{time}` (UTC HHMMSS), `{session}` (first 8 chars of the session id).
/// Unknown braces are left untouched.
fn expand_typescript_name(
    template: &str,
    username: &str,
    hostname: &str,
    connection: &str,
    session_id: &Uuid,
    when: DateTime<Utc>,
) -> String {
    fn sanitize(s: &str) -> String {
        let mapped: String = s
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let collapsed = mapped
            .split('-')
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        if collapsed.is_empty() {
            "unknown".to_string()
        } else {
            collapsed
        }
    }

    let short_session: String = session_id.simple().to_string().chars().take(8).collect();

    template
        .replace("{user}", &sanitize(username))
        .replace("{connection}", &sanitize(connection))
        .replace("{host}", &sanitize(hostname))
        .replace("{date}", &when.format("%Y%m%d").to_string())
        .replace("{time}", &when.format("%H%M%S").to_string())
        .replace("{session}", &short_session)
}

/// Parse autofill credentials JSON and substitute $USERNAME/$PASSWORD placeholders.
/// Returns None if autofill is not configured or the JSON is invalid.
fn parse_autofill_credentials(
    autofill_json: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
) -> Option<Vec<(String, String, String)>> {
    let json_str = autofill_json?;
    if json_str.is_empty() {
        return None;
    }

    let entries: Vec<serde_json::Value> = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "Invalid autofill JSON, ignoring");
            return None;
        }
    };

    let user = username.unwrap_or("");
    let pass = password.unwrap_or("");

    let creds: Vec<(String, String, String)> = entries
        .iter()
        .filter_map(|entry| {
            let url = entry.get("url")?.as_str()?;
            let u = entry.get("username")?.as_str()?;
            let p = entry.get("password")?.as_str()?;

            let url = url.to_string();
            let u = u.replace("$USERNAME", user);
            let p = p.replace("$PASSWORD", pass);

            Some((url, u, p))
        })
        .collect();

    if creds.is_empty() {
        None
    } else {
        Some(creds)
    }
}

/// Hand a web session's browser and its tunnels to the web manager to keep
/// for a reconnect, leaving the session without them.
async fn keep_browser(web: &WebManager, session: &mut Session) {
    let Some(key) = session.keep_key.clone() else {
        return;
    };
    let Some(browser) = session.web_session.take() else {
        return;
    };
    if let Some(handle) = session.login_script_handle.take() {
        handle.abort();
    }
    let kept = crate::web::KeptBrowser {
        session: browser,
        from_session: session.id.to_string(),
        tunnels: std::mem::take(&mut session.tunnels),
        fingerprint: session.reuse_fingerprint.clone(),
        width: session.width,
        height: session.height,
        started_at: session.web_started_at.unwrap_or(session.created_at),
        kept_at: std::time::Instant::now(),
    };
    web.keep(key, kept, &session.id.to_string()).await;
}

/// Kill browser processes if this is a web session, clean up drive directory,
/// abort any running login script, and shut down any SSH tunnel.
///
/// `cleanup_on_close` and `retention_secs` are sourced from `[drive]` config
/// at each call site (see `drive_cleanup_settings`). Per-session drive dirs
/// are only removed when `cleanup_on_close = true`. `retention_secs > 0`
/// schedules the removal that long after session end. With `cleanup_on_close
/// = false` the directory is left in place; the field is also cleared from
/// the session struct so subsequent reads don't think we still own it.
///
/// Note: cross-session persistence (the new session reading the old
/// session's files on disk) is NOT what these flags control. Each session
/// gets its own per-UUID subdirectory under `drive_path`, so even with
/// cleanup_on_close=false the next session sees an empty drive view.
async fn cleanup_browser(
    web: &WebManager,
    session: &mut Session,
    cleanup_on_close: bool,
    retention_secs: u64,
) {
    // Abort login script if still running
    if let Some(handle) = session.login_script_handle.take() {
        handle.abort();
    }

    if let Some(ref mut ws) = session.web_session {
        web.kill(ws).await;
    }
    session.web_session = None;

    // Clean up per-session drive directory if configured to do so.
    if let Some(drive_path) = session.drive_path.take() {
        if cleanup_on_close {
            drive::cleanup_session_dir(drive_path, session.id, retention_secs).await;
        } else {
            tracing::debug!(
                session_id = %session.id,
                "drive cleanup_on_close=false; leaving session drive directory on disk"
            );
        }
    }

    // Shut down SSH tunnel chain (reverse order)
    tunnel::shutdown_chain(&session.tunnels);
    session.tunnels.clear();
}

/// Resolve cleanup behaviour from optional `[drive]` config. Falls back to
/// the historical "always wipe immediately" defaults when no config is set
/// (preserves existing behaviour for installs that never enabled drive).
fn drive_cleanup_settings(drive: &Option<DriveConfig>) -> (bool, u64) {
    match drive {
        Some(d) => (d.cleanup_on_close, d.retention_secs),
        None => (true, 0),
    }
}

/// The settings for a VNC network preset, or `None` for `auto` / unset. An
/// unknown name is refused rather than silently treated as `auto`.
type VncPreset = (&'static str, u8, u8, Option<u8>);
fn vnc_network(preset: Option<&str>) -> Result<Option<VncPreset>, SessionError> {
    match preset.map(str::trim).filter(|p| !p.is_empty()) {
        None | Some("auto") => Ok(None),
        Some(p) => guacd::vnc_network_preset(p).map(Some).ok_or_else(|| {
            SessionError::ValidationError(format!(
                "vnc_network must be one of {}",
                guacd::VNC_NETWORK_PRESETS.join(", ")
            ))
        }),
    }
}

/// A SPICE CA certificate on its way to guacd. guacd's SPICE plugin hands a
/// PEM to spice-gtk to verify the server against, but if the PEM holds no
/// certificate spice-gtk quietly falls back to the system trust store, so a
/// corrupt CA would mean "trust every public CA" rather than "fail". Refuse
/// the session instead. A value that isn't PEM (a file path) is left alone.
fn checked_spice_ca(ca: Option<String>) -> Result<Option<String>, SessionError> {
    let Some(ca) = ca.filter(|c| !c.trim().is_empty()) else {
        return Ok(None);
    };
    if ca.contains("-----BEGIN ") {
        // Each block must parse as a real certificate, not just as base64:
        // adding it to a root store does the full parse.
        let mut store = rustls::RootCertStore::empty();
        let readable = rustls_pemfile::certs(&mut ca.as_bytes())
            .filter_map(Result::ok)
            .filter(|der| store.add(der.clone()).is_ok())
            .count();
        if readable == 0 {
            return Err(SessionError::ValidationError(
                "the SPICE CA certificate could not be read, so the server cannot be verified"
                    .into(),
            ));
        }
    }
    Ok(Some(ca))
}

/// A VDI container username: it becomes the container name suffix and a
/// directory under `home_base`, so only a plain name is accepted. Letters,
/// digits, '.', '_' and '-', at most 32 characters (the Linux limit), not
/// starting with '.' or '-' (which rules out `.` and `..`).
/// An SSH colour scheme from a request: unset or blank for guacd's default,
/// otherwise one of `guacd::SSH_COLOR_SCHEMES`.
/// Longest `ssh_command` accepted.
const MAX_SSH_COMMAND: usize = 4096;

/// Check an SSH command to run instead of the login shell: blank is none, and
/// it is one line of printable text (no control characters, so no newline
/// that would run a second command), at most [`MAX_SSH_COMMAND`] bytes.
pub(crate) fn ssh_command(command: Option<&str>) -> Result<Option<String>, SessionError> {
    let Some(c) = command.map(str::trim).filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    if c.len() > MAX_SSH_COMMAND {
        return Err(SessionError::ValidationError(format!(
            "ssh_command is at most {MAX_SSH_COMMAND} bytes"
        )));
    }
    if c.chars().any(char::is_control) {
        return Err(SessionError::ValidationError(
            "ssh_command must be one line, without control characters".into(),
        ));
    }
    Ok(Some(c.to_string()))
}

fn ssh_color_scheme(scheme: Option<&str>) -> Result<Option<String>, SessionError> {
    match scheme.map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) if crate::guacd::SSH_COLOR_SCHEMES.contains(&s) => Ok(Some(s.to_string())),
        Some(s) => Err(SessionError::ValidationError(format!(
            "ssh_color_scheme must be one of {}, not {s:?}",
            crate::guacd::SSH_COLOR_SCHEMES.join(", ")
        ))),
    }
}

/// Whether a new session for `created_by` would exceed `max_sessions` or
/// `max_sessions_per_user` (0 = unlimited), given every session still held
/// in memory as (owner, status). Only pending and active sessions count:
/// finished ones stay in memory for `session_cleanup_delay_secs` and must
/// not use up the limits meanwhile (#332).
fn session_limit_reached(
    sessions: &[(String, SessionStatus)],
    created_by: &str,
    max_global: usize,
    max_per_user: usize,
) -> Option<String> {
    let live =
        |status: &SessionStatus| matches!(status, SessionStatus::Pending | SessionStatus::Active);
    if max_global > 0 && sessions.iter().filter(|(_, st)| live(st)).count() >= max_global {
        return Some(format!(
            "maximum concurrent sessions reached ({max_global})"
        ));
    }
    if max_per_user > 0
        && sessions
            .iter()
            .filter(|(by, st)| by == created_by && live(st))
            .count()
            >= max_per_user
    {
        return Some(format!(
            "maximum sessions per user reached ({max_per_user})"
        ));
    }
    None
}

/// A fresh Ed25519 keypair for an ad-hoc SSH session: the private key in
/// OpenSSH format, and the public key line to put in `authorized_keys`.
fn ephemeral_ssh_keypair() -> Result<(String, String), String> {
    let keypair = russh::keys::PrivateKey::random(
        &mut russh::keys::key::safe_rng(),
        russh::keys::Algorithm::Ed25519,
    )
    .map_err(|e| format!("keypair generation failed: {e}"))?;
    let private_pem = keypair
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .map_err(|e| format!("private key export failed: {e}"))?;
    let public_key = keypair
        .public_key()
        .to_openssh()
        .map_err(|e| format!("public key export failed: {e}"))?;
    Ok((
        private_pem.to_string(),
        format!("{public_key} rustguac-ephemeral"),
    ))
}

pub(crate) fn valid_vdi_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('.')
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[derive(Debug)]
pub enum SessionError {
    GuacdConnection(String),
    NotFound,
    NotActive,
    ValidationError(String),
    BrowserSpawn(String),
    VdiError(String),
    ShuttingDown,
}

/// Pure token-matching helper — constant-time comparison of a provided
/// token against the session's long-lived share tokens (read/write and
/// read-only) and the in-memory set of short-lived admin shadow tokens.
/// Factored out so the logic is unit-testable without spinning up a full
/// `SessionManager`.
pub(crate) fn check_share_token_match(
    share_token: &str,
    share_token_ro: &str,
    shadow_tokens: &[ShadowToken],
    provided: &str,
    now: DateTime<Utc>,
) -> ShareTokenValidation {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;

    let provided_digest = Sha256::digest(provided.as_bytes());

    // 1. Owner's long-lived share token.
    let expected = Sha256::digest(share_token.as_bytes());
    if bool::from(expected.ct_eq(&provided_digest)) {
        return ShareTokenValidation::Owner;
    }
    let expected_ro = Sha256::digest(share_token_ro.as_bytes());
    if bool::from(expected_ro.ct_eq(&provided_digest)) {
        return ShareTokenValidation::OwnerReadOnly;
    }

    // 2. Short-lived admin shadow tokens (sha256 compared to the
    //    pre-hashed hex stored on the session).
    let provided_hex = hex::encode(provided_digest);
    for t in shadow_tokens {
        if t.expires_at <= now {
            continue;
        }
        if t.token_hash.len() == provided_hex.len()
            && t.token_hash
                .as_bytes()
                .ct_eq(provided_hex.as_bytes())
                .into()
        {
            return ShareTokenValidation::Shadow {
                issued_by: t.issued_by.clone(),
                read_only: t.read_only,
            };
        }
    }
    ShareTokenValidation::Invalid
}

#[cfg(test)]
mod tests {
    #[test]
    fn ssh_commands_are_one_printable_line() {
        assert_eq!(ssh_command(None).unwrap(), None);
        assert_eq!(ssh_command(Some("  ")).unwrap(), None);
        assert_eq!(
            ssh_command(Some(" psql -h db.internal -U alice appdb "))
                .unwrap()
                .as_deref(),
            Some("psql -h db.internal -U alice appdb")
        );
        assert!(ssh_command(Some("psql\nrm -rf ~")).is_err(), "a newline");
        assert!(ssh_command(Some("mysql\u{1b}[2J")).is_err(), "an escape");
        assert!(ssh_command(Some(&"x".repeat(MAX_SSH_COMMAND + 1))).is_err());
        assert!(ssh_command(Some(&"x".repeat(MAX_SSH_COMMAND))).is_ok());
    }

    #[test]
    fn ssh_color_schemes_are_checked() {
        assert_eq!(ssh_color_scheme(None).unwrap(), None);
        assert_eq!(ssh_color_scheme(Some(" ")).unwrap(), None);
        assert_eq!(
            ssh_color_scheme(Some("white-black")).unwrap().as_deref(),
            Some("white-black")
        );
        for s in crate::guacd::SSH_COLOR_SCHEMES {
            assert!(ssh_color_scheme(Some(s)).is_ok());
        }
        // guacd also takes custom palettes, but only the named ones are offered.
        assert!(ssh_color_scheme(Some("foreground:rgb:ff/ff/ff")).is_err());
        assert!(ssh_color_scheme(Some("pink-black")).is_err());
    }

    #[test]
    fn only_pending_and_active_sessions_count_towards_the_limits() {
        use SessionStatus::*;
        let held = |v: &[(&str, SessionStatus)]| -> Vec<(String, SessionStatus)> {
            v.iter().map(|(u, s)| (u.to_string(), s.clone())).collect()
        };
        // #332: two finished sessions waiting for cleanup don't fill a
        // global limit of 2.
        let s = held(&[("a", Completed), ("b", Error), ("c", Active)]);
        assert_eq!(session_limit_reached(&s, "d", 2, 0), None);
        let s = held(&[("a", Active), ("b", Pending), ("c", Completed)]);
        assert!(session_limit_reached(&s, "d", 2, 0)
            .unwrap()
            .contains("concurrent"));
        // Per user, as before.
        let s = held(&[("a", Active), ("a", Completed), ("b", Active)]);
        assert_eq!(session_limit_reached(&s, "a", 0, 2), None);
        let s = held(&[("a", Active), ("a", Pending)]);
        assert!(session_limit_reached(&s, "a", 0, 2)
            .unwrap()
            .contains("per user"));
        // 0 = unlimited.
        assert_eq!(session_limit_reached(&s, "a", 0, 0), None);
    }

    #[test]
    fn ephemeral_keypairs_are_fresh_ed25519_in_openssh_format() {
        let (private_pem, public_key) = ephemeral_ssh_keypair().unwrap();
        assert!(private_pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(public_key.starts_with("ssh-ed25519 "));
        assert!(public_key.ends_with(" rustguac-ephemeral"));
        // The private key round-trips and matches the public key it came with.
        let parsed = russh::keys::PrivateKey::from_openssh(&private_pem).unwrap();
        assert_eq!(
            format!(
                "{} rustguac-ephemeral",
                parsed.public_key().to_openssh().unwrap()
            ),
            public_key
        );
        assert_ne!(
            ephemeral_ssh_keypair().unwrap().1,
            public_key,
            "each call is a new key"
        );
    }

    use super::*;

    #[test]
    fn ad_hoc_requests_cannot_claim_an_entry() {
        // A poweruser's ad-hoc request naming a real entry and a rotation
        // limit of 1 would have deleted that entry's older recordings when
        // the session ended.
        let mut req: CreateSessionRequest = serde_json::from_value(serde_json::json!({
            "session_type": "ssh",
            "hostname": "10.0.0.1",
            "address_book_entry": "shared/prod/db01",
            "address_book_folder": "prod",
            "address_book_protocol": "ssh",
            "entry_display_name": "db01",
            "max_recordings": 1,
            "record_typescript": true,
            "enable_recording": true
        }))
        .unwrap();
        req.clear_entry_only_fields();
        assert_eq!(req.address_book_entry, None);
        assert_eq!(req.address_book_folder, None);
        assert_eq!(req.address_book_protocol, None);
        assert_eq!(req.entry_display_name, None);
        assert_eq!(req.max_recordings, None);
        assert_eq!(req.record_typescript, None);
        // What the caller may choose is left alone.
        assert_eq!(req.hostname.as_deref(), Some("10.0.0.1"));
        assert_eq!(req.enable_recording, Some(true));
    }

    // ── Ad-hoc session policy ──

    fn policy_request(body: serde_json::Value) -> CreateSessionRequest {
        serde_json::from_value(body).unwrap()
    }

    fn policy_config(toml_extra: &str) -> Config {
        let mut config: Config = toml::from_str(toml_extra).unwrap();
        config.recording_path = std::env::temp_dir();
        config
    }

    const VDI_LIMITS: &str = "[vdi]\nenabled = true\ndefault_cpu_limit = 2.0\n\
                              default_memory_limit = 4096\nidle_timeout_mins = 60\n";

    /// A request carrying every field the policy touches, set the way a
    /// caller trying to get around it would set them.
    fn hostile_request() -> CreateSessionRequest {
        policy_request(serde_json::json!({
            "session_type": "vdi",
            "container_image": "desktop:latest",
            "container_username": "alice",
            "container_password": "hunter2",
            "container_env": {"BASH_ENV": "$(id >&2)"},
            "container_cpu_limit": 64.0,
            "container_memory_limit": 1048576,
            "container_idle_timeout_mins": 525600,
            "kerberos_cache": "/etc/krb5.keytab",
            "allow_sharing": true,
            "enable_recording": false,
            "enable_drive": true,
            "address_book_entry": "shared/prod/db01",
            "address_book_protocol": "ssh-2222",
            "max_recordings": 1,
            "record_typescript": true,
            "wol_send_packet": true,
            "wol_mac_addr": "00:11:22:33:44:55",
            "wol_broadcast_addr": "192.0.2.255",
            "wol_udp_port": 9,
            "wol_wait_time": 30,
        }))
    }

    #[test]
    fn adhoc_policy_drops_entry_only_fields_and_fences() {
        let config = policy_config(VDI_LIMITS);
        let mut req = hostile_request();
        apply_adhoc_policy(&mut req, false, &config);
        assert!(req.fence_all_targets);
        assert_eq!(req.container_username, None);
        assert_eq!(req.container_password, None);
        assert_eq!(req.kerberos_cache, None);
        assert_eq!(req.allow_sharing, None);
        assert_eq!(req.address_book_entry, None);
        assert_eq!(req.address_book_protocol, None);
        assert_eq!(req.max_recordings, None);
        assert_eq!(req.record_typescript, None);
        assert_eq!(req.wol_send_packet, None);
        assert_eq!(req.wol_mac_addr, None);
        assert_eq!(req.wol_broadcast_addr, None);
        assert_eq!(req.wol_udp_port, None);
        assert_eq!(req.wol_wait_time, None);
        // audit 2027-01, P16: neither the environment nor an image outside
        // the site's list reaches the container.
        assert_eq!(req.container_env, None);
        assert_eq!(req.container_image, None);
    }

    #[test]
    fn adhoc_vdi_takes_image_and_env_from_config_only() {
        // audit 2027-01, P16: BASH_ENV in any image ran as root.
        let mut req = policy_request(serde_json::json!({
            "session_type": "vdi",
            "container_image": "python:3.12-alpine",
            "container_env": {"BASH_ENV": "$(id >&2)", "PATH": "/tmp:/usr/bin"},
        }));
        // An empty allowed_images means any image for entries, never for
        // an ad-hoc caller, who gets the site default.
        let with_default = policy_config("[vdi]\nenabled = true\ndefault_image = \"desk:1\"\n");
        apply_adhoc_policy(&mut req, false, &with_default);
        assert_eq!(req.container_env, None);
        assert_eq!(req.container_image.as_deref(), Some("desk:1"));

        let listed =
            policy_config("[vdi]\nenabled = true\nallowed_images = [\"desk:1\", \"desk:2\"]\n");
        let mut req = policy_request(serde_json::json!({"container_image": "desk:2"}));
        apply_adhoc_policy(&mut req, false, &listed);
        assert_eq!(req.container_image.as_deref(), Some("desk:2"));
        let mut req = policy_request(serde_json::json!({"container_image": "evil:1"}));
        apply_adhoc_policy(&mut req, false, &listed);
        assert_eq!(req.container_image, None);

        // Neither set: nothing to run.
        let bare = policy_config("[vdi]\nenabled = true\n");
        let mut req = policy_request(serde_json::json!({"container_image": "evil:1"}));
        apply_adhoc_policy(&mut req, false, &bare);
        assert_eq!(req.container_image, None);

        // Admins still choose.
        let mut req = policy_request(serde_json::json!({
            "container_image": "evil:1", "container_env": {"A": "1"},
        }));
        apply_adhoc_policy(&mut req, true, &bare);
        assert_eq!(req.container_image.as_deref(), Some("evil:1"));
        assert!(req.container_env.is_some());
    }

    /// The VDI account name a session would get, on an empty database.
    fn vdi_test_name(container_username: Option<&str>, created_by: &str) -> String {
        let db = crate::db::init_db(std::path::Path::new(":memory:")).unwrap();
        vdi_identity(&db, container_username, created_by, |_| false)
            .unwrap()
            .username
    }

    #[test]
    fn vdi_identities_never_share_an_account_or_owner() {
        let db = crate::db::init_db(std::path::Path::new(":memory:")).unwrap();
        let id = |who: &str| vdi_identity(&db, None, who, |_| false).unwrap();
        let corp = id("alice@corp.com");
        let gmail = id("alice@gmail.com");
        assert_eq!(corp.username, "alice");
        assert_ne!(gmail.username, corp.username);
        assert_ne!(gmail.owner, corp.owner);
        assert_eq!(corp.owner, "user:alice@corp.com");
        // Case does not make a new identity.
        let again = id("Alice@Corp.com");
        assert_eq!(again.username, "alice");
        assert_eq!(again.owner, corp.owner);
        // a.smith and a_smith once both became `a_smith`.
        let dot = id("a.smith@x.com");
        let under = id("a_smith@x.com");
        assert_ne!(dot.username, under.username);
        assert!(!corp.adopt_unlabeled && !dot.adopt_unlabeled);
    }

    #[test]
    fn a_fixed_container_username_is_shared_on_purpose() {
        let db = crate::db::init_db(std::path::Path::new(":memory:")).unwrap();
        let a = vdi_identity(&db, Some("svc"), "a@example.com", |_| false).unwrap();
        let b = vdi_identity(&db, Some("svc"), "b@example.com", |_| false).unwrap();
        assert_eq!(
            (a.username.as_str(), a.owner.as_str()),
            ("svc", "account:svc")
        );
        assert_eq!(a.owner, b.owner);
        // Nobody holds the name, so an older unlabelled container under it
        // was the entry's.
        assert!(a.adopt_unlabeled);
        // Once a user's own account has the name, the entry may no longer
        // use it: everyone connecting would share that user's home.
        vdi_identity(&db, None, "svc@example.com", |_| false).unwrap();
        assert!(matches!(
            vdi_identity(&db, Some("svc"), "c@example.com", |_| false),
            Err(VdiIdentityError::UserAccount(_))
        ));
    }

    // audit 2027-01, P15: an entry with container_username "$vdi_user" let
    // every operator name another user's account (their home directory and
    // running desktop) or root.
    #[test]
    fn a_fixed_vdi_account_never_names_a_user_or_a_system_account() {
        let db = crate::db::init_db(std::path::Path::new(":memory:")).unwrap();
        crate::db::create_user(&db, "kate@corp.com", "", "admin").unwrap();
        let alice = vdi_identity(&db, None, "alice@corp.test", |_| false).unwrap();
        assert_eq!(alice.username, "alice");
        for name in ["alice", "ALICE", "kate"] {
            assert!(
                matches!(
                    vdi_identity(&db, Some(name), "bob@corp.test", |_| false),
                    Err(VdiIdentityError::UserAccount(_))
                ),
                "{name}"
            );
        }

        for (user, pass) in [
            (Some("$vdi_user"), Some("pw1")),
            (Some("svc"), Some("$vdi_pass")),
            (Some("root"), None),
            (Some("Root"), None),
            (Some("daemon"), None),
            (Some("xrdp"), None),
            (Some("_apt"), None),
            (Some("systemd-network"), None),
            (Some("../etc"), None),
            // audit 2027-01, F-P15
            (Some("admin"), None),
            (Some("0"), None),
            (Some("1000"), None),
        ] {
            assert!(
                check_vdi_account_fields(user, pass).is_err(),
                "{user:?} {pass:?}"
            );
        }
        assert!(check_vdi_account_fields(Some("svc"), Some("pw1")).is_ok());
        assert!(check_vdi_account_fields(None, None).is_ok());
    }

    #[test]
    fn adhoc_vdi_session_always_gets_the_callers_own_container() {
        // The VDI username names the container and its home directory, so
        // an ad-hoc request naming another user must not land in theirs.
        let config = policy_config(VDI_LIMITS);
        let mut req = hostile_request();
        apply_adhoc_policy(&mut req, false, &config);
        assert_eq!(
            vdi_test_name(req.container_username.as_deref(), "Mallory.X@example.com"),
            "mallory_x"
        );
    }

    #[test]
    fn adhoc_policy_never_turns_site_recording_off() {
        let on = policy_config("");
        assert!(on.recording_enabled());
        let mut req = policy_request(serde_json::json!({ "enable_recording": false }));
        apply_adhoc_policy(&mut req, false, &on);
        assert!(recording_enabled_for(req.enable_recording, &on));

        // Turning it on is always allowed, with recording on or off site-wide.
        let off = policy_config("[recording]\nenabled = false\n");
        for config in [&on, &off] {
            let mut req = policy_request(serde_json::json!({ "enable_recording": true }));
            apply_adhoc_policy(&mut req, false, config);
            assert!(recording_enabled_for(req.enable_recording, config));
        }
        let mut req = policy_request(serde_json::json!({ "enable_recording": false }));
        apply_adhoc_policy(&mut req, false, &off);
        assert!(!recording_enabled_for(req.enable_recording, &off));
    }

    #[test]
    fn adhoc_policy_never_turns_a_disabled_drive_on() {
        for disabled in [
            policy_config(""),
            policy_config("[drive]\nenabled = false\n"),
        ] {
            let mut req = policy_request(serde_json::json!({ "enable_drive": true }));
            apply_adhoc_policy(&mut req, false, &disabled);
            assert!(!drive::is_drive_enabled(&disabled.drive, req.enable_drive));
        }
        // Where the site enables it, a caller may still turn it off.
        let enabled = policy_config("[drive]\nenabled = true\n");
        let mut req = policy_request(serde_json::json!({ "enable_drive": false }));
        apply_adhoc_policy(&mut req, false, &enabled);
        assert!(!drive::is_drive_enabled(&enabled.drive, req.enable_drive));
        let mut req = policy_request(serde_json::json!({ "enable_drive": true }));
        apply_adhoc_policy(&mut req, false, &enabled);
        assert!(drive::is_drive_enabled(&enabled.drive, req.enable_drive));
    }

    #[test]
    fn adhoc_policy_caps_vdi_resources_at_the_site_defaults() {
        let config = policy_config(VDI_LIMITS);
        // Over the defaults (or 0, which Docker reads as unlimited) falls
        // back to the default.
        let mut req = hostile_request();
        apply_adhoc_policy(&mut req, false, &config);
        assert_eq!(req.container_cpu_limit, None);
        assert_eq!(req.container_memory_limit, None);
        assert_eq!(req.container_idle_timeout_mins, None);
        let mut req = policy_request(serde_json::json!({
            "container_cpu_limit": 0.0, "container_memory_limit": 0,
        }));
        apply_adhoc_policy(&mut req, false, &config);
        assert_eq!(req.container_cpu_limit, None);
        assert_eq!(req.container_memory_limit, None);
        // At or under them is kept.
        let mut req = policy_request(serde_json::json!({
            "container_cpu_limit": 1.5, "container_memory_limit": 4096,
            "container_idle_timeout_mins": 0,
        }));
        apply_adhoc_policy(&mut req, false, &config);
        assert_eq!(req.container_cpu_limit, Some(1.5));
        assert_eq!(req.container_memory_limit, Some(4096));
        assert_eq!(req.container_idle_timeout_mins, Some(0));
        // A default of 0 is no limit, so there is nothing to cap at.
        let unlimited = policy_config("[vdi]\nenabled = true\n");
        let mut req = policy_request(serde_json::json!({
            "container_cpu_limit": 8.0, "container_memory_limit": 65536,
        }));
        apply_adhoc_policy(&mut req, false, &unlimited);
        assert_eq!(req.container_cpu_limit, Some(8.0));
        assert_eq!(req.container_memory_limit, Some(65536));
    }

    #[test]
    fn adhoc_policy_leaves_an_admin_request_as_sent() {
        let config = policy_config(VDI_LIMITS);
        let before = serde_json::to_value(hostile_request()).unwrap();
        let mut req = hostile_request();
        apply_adhoc_policy(&mut req, true, &config);
        assert!(!req.fence_all_targets);
        assert_eq!(serde_json::to_value(&req).unwrap(), before);
        assert_eq!(
            vdi_test_name(req.container_username.as_deref(), "admin@example.com"),
            "alice"
        );
        assert!(!recording_enabled_for(req.enable_recording, &config));
    }

    #[test]
    fn saved_entry_settings_still_reach_the_session() {
        // Entry connects never pass through the ad-hoc policy: an entry's
        // fixed VDI account, its recording opt-out and its drive opt-in
        // still apply.
        let config = policy_config(VDI_LIMITS);
        let req = hostile_request();
        assert!(!req.fence_all_targets);
        assert_eq!(
            vdi_test_name(req.container_username.as_deref(), "bob@example.com"),
            "alice"
        );
        assert!(!recording_enabled_for(req.enable_recording, &config));
        assert!(drive::is_drive_enabled(&config.drive, req.enable_drive));
        assert_eq!(req.container_cpu_limit, Some(64.0));
    }

    #[test]
    fn a_corrupt_spice_ca_refuses_rather_than_trusting_public_cas() {
        // A real self-signed test certificate (its key was never kept), so the
        // good case parses for real.
        let good = String::from("-----BEGIN CERTIFICATE-----\nMIIBmTCCAT+gAwIBAgIUAWvkjT5hkkeIilvXPANcuXWGz2cwCgYIKoZIzj0EAwIw\nITEfMB0GA1UEAwwWcnVzdGd1YWMtdGVzdC1zcGljZS1jYTAgFw0yNjEwMTkyMTU1\nMTJaGA8yMTI2MDkyNTIxNTUxMlowITEfMB0GA1UEAwwWcnVzdGd1YWMtdGVzdC1z\ncGljZS1jYTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIvhWKoJ7dEZN36dAM8m\n2ojVFBkn4qxiiOi5YhND5Hy1VDLy2Q86C23Gg8hk/fbRkoq8iTUY3gC55Dm8eirF\noqCjUzBRMB0GA1UdDgQWBBQ08QKHFP8vcO712KrHi0jq/5I/LTAfBgNVHSMEGDAW\ngBQ08QKHFP8vcO712KrHi0jq/5I/LTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49\nBAMCA0gAMEUCIAWylpMd4z0/RzhqoZ5KrRM7yK7dqBPtqSURR9N/EIDCAiEA3ZKQ\nEBXwI56ZrYSCVoZtTmBidFJ02/UkSjL93Wpg+Ko=\n-----END CERTIFICATE-----\n");
        assert_eq!(checked_spice_ca(Some(good.clone())).unwrap(), Some(good));
        assert_eq!(checked_spice_ca(None).unwrap(), None);
        assert_eq!(checked_spice_ca(Some("  ".into())).unwrap(), None);
        // Not PEM (a path): passed through as before.
        assert!(checked_spice_ca(Some("/etc/pki/spice-ca.pem".into())).is_ok());
        // Claims to be PEM, holds no certificate: refused.
        for bad in [
            "-----BEGIN CERTIFICATE-----\nnot base64 at all\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        ] {
            assert!(checked_spice_ca(Some(bad.into())).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn vnc_entries_do_not_resize_the_server_unless_set() {
        // The request field defaults to "don't resize", so an entry or ad-hoc
        // VNC connection that says nothing leaves the server's screen alone.
        let req: CreateSessionRequest =
            serde_json::from_value(serde_json::json!({"session_type": "vnc", "hostname": "h"}))
                .unwrap();
        assert!(!req.vnc_resize.unwrap_or(false));
        let req: CreateSessionRequest = serde_json::from_value(
            serde_json::json!({"session_type": "vnc", "hostname": "h", "vnc_resize": true}),
        )
        .unwrap();
        assert_eq!(req.vnc_resize, Some(true));
    }

    #[test]
    fn vnc_network_preset_names_are_checked() {
        assert!(vnc_network(None).unwrap().is_none());
        assert!(vnc_network(Some("")).unwrap().is_none());
        assert!(vnc_network(Some("auto")).unwrap().is_none());
        assert_eq!(
            vnc_network(Some("lan")).unwrap().unwrap().0,
            "ultra zrle hextile copyrect raw"
        );
        assert!(
            vnc_network(Some("modem")).is_err(),
            "an unknown preset is refused, not ignored"
        );
    }

    #[test]
    fn vdi_username_must_be_a_plain_name() {
        // It becomes a directory under home_base that is bind-mounted into the
        // container, so anything that could leave home_base is refused.
        for ok in ["alice", "svc.backup", "j_smith-2", "A1", &"a".repeat(32)] {
            assert!(valid_vdi_username(ok), "{ok} should be accepted");
        }
        for bad in [
            "",
            "..",
            ".",
            "../../etc",
            "../root",
            "a/b",
            "/etc",
            ".hidden",
            "-rf",
            "a b",
            "a\\b",
            "é",
            &"a".repeat(33),
        ] {
            assert!(!valid_vdi_username(bad), "{bad:?} should be refused");
        }
    }

    // ── Typescript filename templating (#159) ──

    fn ts_when() -> DateTime<Utc> {
        // 2026-06-10 14:30:22 UTC
        DateTime::from_timestamp(1_781_101_822, 0).unwrap()
    }

    fn ts_id() -> Uuid {
        Uuid::parse_str("0123abcd-1111-2222-3333-444455556666").unwrap()
    }

    #[test]
    fn typescript_name_expands_all_tokens() {
        let got = expand_typescript_name(
            "{connection}-{user}-{date}-{time}-{host}-{session}",
            "alice",
            "switch01",
            "Core Switch 01",
            &ts_id(),
            ts_when(),
        );
        assert_eq!(
            got,
            "Core-Switch-01-alice-20260610-143022-switch01-0123abcd"
        );
    }

    #[test]
    fn typescript_name_default_template() {
        let got = expand_typescript_name(
            DEFAULT_TYPESCRIPT_NAME,
            "bob",
            "rtr-2",
            "Edge Router",
            &ts_id(),
            ts_when(),
        );
        assert_eq!(got, "Edge-Router-bob-20260610-143022");
    }

    #[test]
    fn typescript_name_sanitises_path_traversal_and_oidc_email() {
        // A crafted entry name must not escape the typescript dir, and an
        // OIDC email username must reduce to a safe basename.
        let got = expand_typescript_name(
            "{connection}-{user}",
            "alice@sol1.com.au",
            "h",
            "../../etc/cron.d/evil",
            &ts_id(),
            ts_when(),
        );
        assert!(!got.contains('/'), "no path separators: {got}");
        assert!(!got.contains(".."), "no traversal: {got}");
        assert_eq!(got, "etc-cron-d-evil-alice-sol1-com-au");
    }

    #[test]
    fn typescript_name_empty_value_falls_back_to_unknown() {
        let got = expand_typescript_name("{user}", "", "h", "c", &ts_id(), ts_when());
        assert_eq!(got, "unknown");
    }

    #[test]
    fn typescript_name_unknown_token_left_literal() {
        let got = expand_typescript_name("pre-{bogus}-{user}", "x", "h", "c", &ts_id(), ts_when());
        assert_eq!(got, "pre-{bogus}-x");
    }

    fn make_shadow(raw: &str, issued_by: &str, expires_at: DateTime<Utc>) -> ShadowToken {
        use sha2::{Digest, Sha256};
        ShadowToken {
            token_hash: hex::encode(Sha256::digest(raw.as_bytes())),
            issued_by: issued_by.to_string(),
            expires_at,
            read_only: false,
        }
    }

    #[test]
    fn share_token_owner_match() {
        let now = Utc::now();
        let v = check_share_token_match("owner-secret", "ro-secret", &[], "owner-secret", now);
        assert_eq!(v, ShareTokenValidation::Owner);
    }

    #[test]
    fn share_token_wrong_returns_invalid() {
        let now = Utc::now();
        let v = check_share_token_match("owner-secret", "ro-secret", &[], "wrong", now);
        assert_eq!(v, ShareTokenValidation::Invalid);
    }

    #[test]
    fn share_token_empty_provided_invalid() {
        let now = Utc::now();
        let v = check_share_token_match("owner-secret", "ro-secret", &[], "", now);
        assert_eq!(v, ShareTokenValidation::Invalid);
    }

    #[test]
    fn share_token_shadow_hit_returns_issued_by() {
        let now = Utc::now();
        let shadow = make_shadow(
            "shadow-raw",
            "admin@example.com",
            now + chrono::Duration::minutes(5),
        );
        let v = check_share_token_match("owner-secret", "ro-secret", &[shadow], "shadow-raw", now);
        assert_eq!(
            v,
            ShareTokenValidation::Shadow {
                issued_by: "admin@example.com".into(),
                read_only: false,
            }
        );
    }

    #[test]
    fn share_token_expired_shadow_rejected() {
        let now = Utc::now();
        let expired = make_shadow("shadow-raw", "admin", now - chrono::Duration::minutes(1));
        let v = check_share_token_match("owner-secret", "ro-secret", &[expired], "shadow-raw", now);
        assert_eq!(v, ShareTokenValidation::Invalid);
    }

    #[test]
    fn share_token_expires_at_now_treated_as_expired() {
        // Boundary: expires_at <= now must reject.
        let now = Utc::now();
        let at_boundary = make_shadow("shadow-raw", "admin", now);
        let v = check_share_token_match(
            "owner-secret",
            "ro-secret",
            &[at_boundary],
            "shadow-raw",
            now,
        );
        assert_eq!(v, ShareTokenValidation::Invalid);
    }

    #[test]
    fn share_token_multiple_shadows_one_matches() {
        let now = Utc::now();
        let ttl = now + chrono::Duration::minutes(5);
        let a = make_shadow("aaa", "admin1", ttl);
        let b = make_shadow("bbb", "admin2", ttl);
        let c = make_shadow("ccc", "admin3", ttl);
        let shadows = vec![a, b, c];
        let v = check_share_token_match("owner", "ro-secret", &shadows, "bbb", now);
        assert_eq!(
            v,
            ShareTokenValidation::Shadow {
                issued_by: "admin2".into(),
                read_only: false,
            }
        );
    }

    #[test]
    fn share_token_owner_wins_over_shadow_of_same_string() {
        // If somehow a shadow's raw value equalled the owner's share token,
        // the owner path takes precedence (owner is checked first).
        let now = Utc::now();
        let shadow = make_shadow("collide", "admin", now + chrono::Duration::minutes(5));
        let v = check_share_token_match("collide", "ro-secret", &[shadow], "collide", now);
        assert_eq!(v, ShareTokenValidation::Owner);
    }

    #[test]
    fn share_token_validation_is_valid_helper() {
        assert!(ShareTokenValidation::Owner.is_valid());
        assert!(ShareTokenValidation::OwnerReadOnly.is_valid());
        assert!(ShareTokenValidation::Shadow {
            issued_by: "x".into(),
            read_only: false,
        }
        .is_valid());
        assert!(!ShareTokenValidation::Invalid.is_valid());
    }

    #[test]
    fn share_token_readonly_match() {
        let now = Utc::now();
        let v = check_share_token_match("owner-secret", "ro-secret", &[], "ro-secret", now);
        assert_eq!(v, ShareTokenValidation::OwnerReadOnly);
        assert!(v.is_read_only());
    }

    #[test]
    fn share_token_read_write_is_not_read_only() {
        let now = Utc::now();
        let v = check_share_token_match("owner-secret", "ro-secret", &[], "owner-secret", now);
        assert!(!v.is_read_only());
    }

    #[test]
    fn share_token_read_only_shadow_carries_flag() {
        let now = Utc::now();
        let mut shadow = make_shadow("shadow-raw", "admin", now + chrono::Duration::minutes(5));
        shadow.read_only = true;
        let v = check_share_token_match("owner-secret", "ro-secret", &[shadow], "shadow-raw", now);
        assert_eq!(
            v,
            ShareTokenValidation::Shadow {
                issued_by: "admin".into(),
                read_only: true,
            }
        );
        assert!(v.is_read_only());
    }

    // ── SessionManager async tests (in-memory, no disk/browser/guacd) ──
    //
    // These exercise the mint → validate → audit path end-to-end without
    // spinning up guacd, a browser, or touching the real recording dir.

    fn seed_test_session(share_token: &str) -> Session {
        Session {
            id: Uuid::new_v4(),
            session_type: SessionType::Ssh,
            status: SessionStatus::Active,
            created_at: Utc::now(),
            hostname: "test-host".into(),
            username: "alice".into(),
            url: None,
            banner: None,
            guacd_stream: None,
            connection_id: "conn-test".into(),
            share_token: share_token.to_string(),
            share_token_ro: format!("{share_token}-ro"),
            width: 1024,
            height: 768,
            active_connections: 0,
            created_by: "alice".into(),
            cancel: CancellationToken::new(),
            web_session: None,
            deferred_params: None,
            drive_path: None,
            tunnels: Vec::new(),
            container_id: None,
            container_name: None,
            recording_enabled: false,
            address_book_entry: None,
            address_book_folder: None,
            address_book_protocol: None,
            entry_display_name: None,
            max_recordings: None,
            login_script_handle: None,
            shadow_tokens: Vec::new(),
            share_allowed: true,
            fullscreen_on_connect: false,
            reuse_fingerprint: String::new(),
            keep_key: None,
            web_started_at: None,
            autohide_side_tabs: false,
            file_manager_enabled: true,
            printing_enabled: false,
            printing_method: None,
            first_connected: None,
            joiner_recordings: 0,
            live_recordings: Vec::new(),
        }
    }

    fn new_manager_for_tests() -> SessionManager {
        // Build a config pointing at a unique temp recording dir so the
        // real dir isn't touched and parallel tests don't collide.
        let mut config = crate::config::Config::default();
        let tmp = std::env::temp_dir().join(format!("rustguac-sessmgr-test-{}", Uuid::new_v4()));
        config.recording_path = tmp.clone();
        // xvnc/chromium paths are only stored, not exec'd — placeholders are fine.
        config.xvnc_path = "/bin/true".into();
        config.chromium_path = "/bin/true".into();
        config.login_scripts_dir = "/tmp".into();
        SessionManager::new(config, None)
    }

    async fn insert_session(mgr: &SessionManager, session: Session) -> Uuid {
        let id = session.id;
        mgr.sessions
            .write()
            .await
            .insert(id, Arc::new(Mutex::new(session)));
        id
    }

    #[tokio::test]
    async fn shutdown_ends_sessions_and_waits_for_proxies() {
        let mgr = Arc::new(new_manager_for_tests());
        insert_session(&mgr, seed_test_session("a")).await;
        insert_session(&mgr, seed_test_session("b")).await;
        // A proxy still writing its history row for 150 ms.
        let held = {
            let mgr = mgr.clone();
            tokio::spawn(async move {
                let _guard = mgr.proxy_guard();
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let started = std::time::Instant::now();
        assert_eq!(mgr.shutdown_all(std::time::Duration::from_secs(5)).await, 2);
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(100),
            "waited for the proxy"
        );
        assert!(mgr.is_shutting_down());
        assert!(mgr.sessions.read().await.is_empty());
        held.await.unwrap();
    }

    #[tokio::test]
    async fn max_duration_zero_disables_the_reaper() {
        // #388: 0 is documented as "no limit", but it reaped every session.
        for (limit, expect) in [(0u64, 0usize), (60, 1)] {
            let mut mgr = new_manager_for_tests();
            mgr.config.session_max_duration_secs = limit;
            let mut session = seed_test_session("owner-secret");
            session.created_at = Utc::now() - chrono::Duration::hours(1);
            insert_session(&mgr, session).await;
            assert_eq!(mgr.reap_expired_sessions().await, expect, "limit {limit}");
        }
    }

    #[tokio::test]
    async fn manager_owner_token_validates() {
        let mgr = new_manager_for_tests();
        let id = insert_session(&mgr, seed_test_session("owner-secret")).await;
        assert_eq!(
            mgr.validate_share_token(id, "owner-secret").await,
            ShareTokenValidation::Owner
        );
        assert_eq!(
            mgr.validate_share_token(id, "wrong").await,
            ShareTokenValidation::Invalid
        );
    }

    #[tokio::test]
    async fn manager_mint_shadow_then_validate() {
        let mgr = new_manager_for_tests();
        let id = insert_session(&mgr, seed_test_session("owner-secret")).await;

        let (raw, expires_at) = mgr
            .mint_shadow_token(id, "admin@example.com", false)
            .await
            .expect("mint");
        assert!(expires_at > Utc::now());
        // 10-minute TTL — allow small scheduling drift.
        let ttl_ms = (expires_at - Utc::now()).num_milliseconds();
        assert!(ttl_ms > 9 * 60 * 1000 && ttl_ms <= 10 * 60 * 1000);

        // Shadow validates and returns the issuer.
        match mgr.validate_share_token(id, &raw).await {
            ShareTokenValidation::Shadow {
                issued_by,
                read_only,
            } => {
                assert_eq!(issued_by, "admin@example.com");
                assert!(!read_only);
            }
            other => panic!("expected Shadow variant, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn manager_shadow_token_is_session_scoped() {
        // IDOR guard: a shadow token minted for session A must NOT validate
        // against session B.
        let mgr = new_manager_for_tests();
        let id_a = insert_session(&mgr, seed_test_session("owner-a")).await;
        let id_b = insert_session(&mgr, seed_test_session("owner-b")).await;
        let (raw, _) = mgr
            .mint_shadow_token(id_a, "admin", false)
            .await
            .expect("mint");
        assert_eq!(
            mgr.validate_share_token(id_b, &raw).await,
            ShareTokenValidation::Invalid
        );
    }

    #[tokio::test]
    async fn manager_mint_prunes_expired_shadow_tokens() {
        let mgr = new_manager_for_tests();
        let mut session = seed_test_session("owner");
        let id = session.id;
        // Seed an already-expired shadow token directly.
        session.shadow_tokens.push(ShadowToken {
            token_hash: "deadbeef".into(),
            issued_by: "stale".into(),
            expires_at: Utc::now() - chrono::Duration::hours(1),
            read_only: false,
        });
        mgr.sessions
            .write()
            .await
            .insert(id, Arc::new(Mutex::new(session)));

        // Mint pruning is documented on mint_shadow_token.
        let _ = mgr.mint_shadow_token(id, "admin", false).await.unwrap();

        let sessions = mgr.sessions.read().await;
        let guard = sessions.get(&id).unwrap().lock().await;
        assert_eq!(guard.shadow_tokens.len(), 1, "expired should be pruned");
        assert_ne!(guard.shadow_tokens[0].issued_by, "stale");
    }

    #[tokio::test]
    async fn manager_readonly_share_token_validates() {
        let mgr = new_manager_for_tests();
        let id = insert_session(&mgr, seed_test_session("owner-secret")).await;
        let v = mgr.validate_share_token(id, "owner-secret-ro").await;
        assert_eq!(v, ShareTokenValidation::OwnerReadOnly);
    }

    #[test]
    fn session_info_exposes_both_share_urls_only_when_allowed() {
        let mut session = seed_test_session("rw");
        let info = session.info();
        assert_eq!(
            info.share_url.as_deref(),
            Some(format!("/client/{}?token=rw", session.id).as_str())
        );
        assert_eq!(
            info.share_url_readonly.as_deref(),
            Some(format!("/client/{}?token=rw-ro", session.id).as_str())
        );
        assert_eq!(info.client_url, format!("/client/{}", session.id));

        session.file_manager_enabled = false;
        let info = session.info();
        assert_eq!(info.client_url, format!("/client/{}", session.id));
        assert_eq!(
            info.share_url.as_deref(),
            Some(format!("/client/{}?token=rw", session.id).as_str())
        );

        session.share_allowed = false;
        let info = session.info();
        assert!(info.share_url.is_none());
        assert!(info.share_url_readonly.is_none());
    }

    #[tokio::test]
    async fn manager_mint_read_only_shadow() {
        let mgr = new_manager_for_tests();
        let id = insert_session(&mgr, seed_test_session("owner")).await;
        let (raw, _) = mgr.mint_shadow_token(id, "admin", true).await.unwrap();
        assert!(mgr.validate_share_token(id, &raw).await.is_read_only());
    }

    /// H3: shadowing a session nobody has connected to yet would make the
    /// admin its owner (the stream goes to the first connection), so mint
    /// must refuse it.
    #[tokio::test]
    async fn manager_mint_refuses_pending_session() {
        let mgr = new_manager_for_tests();
        let mut seed = seed_test_session("owner");
        seed.status = SessionStatus::Pending;
        let id = insert_session(&mgr, seed).await;
        assert!(matches!(
            mgr.mint_shadow_token(id, "admin", false).await,
            Err(SessionError::NotActive)
        ));
        let sessions = mgr.sessions.read().await;
        let guard = sessions.get(&id).unwrap().lock().await;
        assert!(guard.shadow_tokens.is_empty());
    }

    #[tokio::test]
    async fn manager_mint_unknown_session_not_found() {
        let mgr = new_manager_for_tests();
        assert!(matches!(
            mgr.mint_shadow_token(Uuid::new_v4(), "admin", false).await,
            Err(SessionError::NotFound)
        ));
    }

    #[tokio::test]
    async fn manager_validate_rejects_unknown_session() {
        let mgr = new_manager_for_tests();
        let phantom = Uuid::new_v4();
        assert_eq!(
            mgr.validate_share_token(phantom, "anything").await,
            ShareTokenValidation::Invalid
        );
    }

    #[tokio::test]
    async fn manager_disconnect_viewer_saturating_decrement() {
        let mgr = new_manager_for_tests();
        let mut seed = seed_test_session("owner");
        seed.active_connections = 2;
        let id = insert_session(&mgr, seed).await;

        mgr.disconnect_viewer(id).await;
        mgr.disconnect_viewer(id).await;
        // One extra call must NOT underflow to u32::MAX.
        mgr.disconnect_viewer(id).await;

        let sessions = mgr.sessions.read().await;
        let guard = sessions.get(&id).unwrap().lock().await;
        assert_eq!(guard.active_connections, 0);
    }

    #[tokio::test]
    async fn test_check_allowed_network_ipv4_match() {
        assert!(
            check_allowed_network("127.0.0.1", 22, &["127.0.0.0/8".into()])
                .await
                .is_ok()
        );
        assert!(
            check_allowed_network("10.1.2.3", 80, &["10.0.0.0/8".into()])
                .await
                .is_ok()
        );
    }

    /// GHSA-x9rq-pxm3-hqpx: rustguac's own loopback address is never a
    /// target, even with all of loopback (or everything) allowed.
    #[tokio::test]
    async fn the_internal_address_is_never_a_target() {
        for allowed in [
            vec!["127.0.0.0/8".to_string()],
            vec!["0.0.0.0/0".into(), "::/0".into()],
        ] {
            for host in ["127.0.0.2", "::ffff:127.0.0.2"] {
                let err = allowed_address(host, 5900, &allowed).await.unwrap_err();
                assert!(err.to_string().contains("reserved"), "{host}: {err}");
            }
            // Other loopback addresses only when loopback is listed: a
            // catch-all entry does not cover it (audit 2027-01, P10).
            let loopback_listed = allowed[0] == "127.0.0.0/8";
            for host in ["127.0.0.1", "127.0.0.3"] {
                assert_eq!(
                    allowed_address(host, 5900, &allowed).await.is_ok(),
                    loopback_listed,
                    "{host} with {allowed:?}"
                );
            }
        }
    }

    /// audit 2027-01, P10: every session type goes through the shared rules,
    /// so the documented "allow any" value does not reach the metadata
    /// service or loopback, and `::/0` does not admit IPv4 via `::ffff:`.
    #[tokio::test]
    async fn catch_all_allowlist_keeps_loopback_link_local_and_mapped_ipv4_out() {
        let any = vec!["0.0.0.0/0".to_string(), "::/0".to_string()];
        for host in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "127.0.0.1",
            "0.0.0.0",
            "::1",
        ] {
            assert!(allowed_address(host, 80, &any).await.is_err(), "{host}");
        }
        assert!(allowed_address("localhost", 80, &any).await.is_err());
        assert_eq!(
            allowed_address("::ffff:10.0.0.5", 80, &any)
                .await
                .unwrap()
                .to_string(),
            "10.0.0.5"
        );
        let v6_any = vec!["10.99.0.0/24".to_string(), "::/0".to_string()];
        assert!(allowed_address("::ffff:169.254.169.254", 5900, &v6_any)
            .await
            .is_err());
        assert!(allowed_address("::ffff:8.8.8.8", 5900, &v6_any)
            .await
            .is_err());
        // The default lists name loopback explicitly, so it keeps working.
        let default = crate::config::Config::default().ssh_allowed_networks;
        assert!(allowed_address("127.0.0.1", 22, &default).await.is_ok());
        assert!(allowed_address("::1", 22, &default).await.is_ok());
    }

    #[tokio::test]
    async fn test_check_allowed_network_ipv4_denied() {
        let err = check_allowed_network("8.8.8.8", 22, &["127.0.0.0/8".into()]).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn test_check_allowed_network_empty_allowlist() {
        let err = check_allowed_network("127.0.0.1", 22, &[]).await;
        assert!(err.is_err());
        let msg = format!("{}", err.unwrap_err());
        assert!(msg.contains("no valid CIDR"), "got: {}", msg);
    }

    #[tokio::test]
    async fn test_check_allowed_network_multiple_cidrs() {
        let cidrs = vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()];
        assert!(check_allowed_network("10.1.1.1", 22, &cidrs).await.is_ok());
        assert!(check_allowed_network("192.168.1.1", 22, &cidrs)
            .await
            .is_ok());
        assert!(check_allowed_network("172.16.0.1", 22, &cidrs)
            .await
            .is_err());
    }

    /// The fence flag is server-set; a request body must not switch it off.
    #[test]
    fn fence_flag_is_never_read_from_json() {
        let req: CreateSessionRequest = serde_json::from_value(serde_json::json!({
            "session_type": "ssh",
            "hostname": "127.0.0.1",
            "fence_all_targets": true,
        }))
        .unwrap();
        assert!(!req.fence_all_targets);
    }

    fn fenced_request(extra: serde_json::Value) -> CreateSessionRequest {
        let mut body = serde_json::json!({ "hostname": "127.0.0.1" });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let mut req: CreateSessionRequest = serde_json::from_value(body).unwrap();
        req.fence_all_targets = true;
        req
    }

    /// H5: a non-admin ad-hoc session cannot use a jump host outside the SSH
    /// allowlist to make rustguac dial an arbitrary address.
    #[tokio::test]
    async fn fenced_jump_host_outside_allowlist_refused() {
        let mgr = new_manager_for_tests();
        let req = fenced_request(serde_json::json!({
            "session_type": "ssh",
            "jump_host": "192.0.2.10",
        }));
        match mgr.create_session(req, "pu@example.com".into()).await {
            Err(SessionError::ValidationError(msg)) => {
                assert!(msg.contains("jump host"), "got: {msg}")
            }
            other => panic!(
                "expected jump host refusal, got {:?}",
                other.map(|i| i.session_id)
            ),
        }
    }

    /// A stand-in for guacd: answers `select` with `names` as the parameters
    /// it wants, sends the `connect` values it gets back (by name) down the
    /// channel, and hangs up, so the session itself then fails.
    async fn fake_guacd(
        names: &[&str],
    ) -> (
        String,
        tokio::sync::oneshot::Receiver<HashMap<String, String>>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut parser = crate::protocol::InstructionParser::new();
            let mut buf = vec![0u8; 16384];
            loop {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                for ins in parser.receive(&text).into_iter().flatten() {
                    match ins.opcode.as_str() {
                        "select" => {
                            let args = crate::protocol::Instruction::new("args", names.clone());
                            let _ = sock.write_all(args.encode().as_bytes()).await;
                        }
                        "connect" => {
                            let _ = tx.send(names.iter().cloned().zip(ins.args).collect());
                            return;
                        }
                        _ => {}
                    }
                }
            }
        });
        (addr, rx)
    }

    /// The multi-address tests use `localhost`, which is 127.0.0.1 and ::1 on
    /// most systems. Where it is IPv4 only, those checks have nothing to
    /// show and are skipped.
    async fn localhost_is_dual_stack() -> bool {
        let addrs = resolve_host("localhost", 0).await.unwrap_or_default();
        let dual = addrs.iter().any(|a| a.is_ipv4()) && addrs.iter().any(|a| a.is_ipv6());
        if !dual {
            eprintln!("localhost is not dual-stack here; skipping the multi-address check");
        }
        dual
    }

    /// A test manager whose guacd is `guacd_addr` and whose RDP and VNC
    /// (SPICE) allowlists are `networks`.
    fn manager_with_guacd(guacd_addr: &str, networks: &[&str]) -> SessionManager {
        let list: Vec<String> = networks.iter().map(|n| n.to_string()).collect();
        let config = crate::config::Config {
            recording_path: std::env::temp_dir()
                .join(format!("rustguac-sessmgr-test-{}", Uuid::new_v4())),
            xvnc_path: "/bin/true".into(),
            chromium_path: "/bin/true".into(),
            login_scripts_dir: "/tmp".into(),
            guacd_addr: guacd_addr.to_string(),
            rdp_allowed_networks: list.clone(),
            vnc_allowed_networks: list,
            ..Default::default()
        };
        SessionManager::new(config, None)
    }

    /// What guacd is told to dial for `req`, against the given allowlist.
    async fn guacd_hostname_for(req: CreateSessionRequest, networks: &[&str]) -> String {
        let (addr, rx) = fake_guacd(&["hostname", "port", "proxy"]).await;
        let mgr = manager_with_guacd(&addr, networks);
        let _ = mgr.create_session(req, "pu@example.com".into()).await;
        let args = tokio::time::timeout(std::time::Duration::from_secs(10), rx)
            .await
            .expect("guacd was never asked to connect")
            .unwrap();
        args["hostname"].clone()
    }

    fn rdp_request(hostname: &str, fenced: bool) -> CreateSessionRequest {
        let mut req: CreateSessionRequest = serde_json::from_value(serde_json::json!({
            "session_type": "rdp",
            "hostname": hostname,
            "username": "u",
            "password": "p",
            "ignore_cert": true,
        }))
        .unwrap();
        req.fence_all_targets = fenced;
        req
    }

    /// audit 2027-01, P8: guacd used to get the RDP target's name and resolve
    /// it again, so a name with an allowed and a forbidden address (or one
    /// whose DNS answer changes) passed the check and connected elsewhere.
    /// `localhost` has two addresses here, 127.0.0.1 (allowed) and ::1 (not).
    #[tokio::test]
    async fn fenced_rdp_target_is_pinned_to_the_checked_address() {
        let host = guacd_hostname_for(rdp_request("localhost", true), &["127.0.0.0/8"]).await;
        assert_eq!(host, "127.0.0.1");
        // Fenced callers get the address even when every address is allowed.
        let host =
            guacd_hostname_for(rdp_request("localhost", true), &["127.0.0.0/8", "::1/128"]).await;
        assert!(host == "127.0.0.1" || host == "::1", "got {host}");
    }

    /// audit 2027-01, P8: a saved entry or admin keeps the name (certificate
    /// names, Kerberos) only when every address it resolves to is allowed.
    #[tokio::test]
    async fn unfenced_rdp_target_keeps_the_name_only_when_all_addresses_pass() {
        if localhost_is_dual_stack().await {
            let host = guacd_hostname_for(rdp_request("localhost", false), &["127.0.0.0/8"]).await;
            assert_eq!(host, "127.0.0.1");
        }
        let host =
            guacd_hostname_for(rdp_request("localhost", false), &["127.0.0.0/8", "::1/128"]).await;
        assert_eq!(host, "localhost");
    }

    /// audit 2027-01, P8: the same for direct SPICE targets.
    #[tokio::test]
    async fn fenced_spice_target_is_pinned_to_the_checked_address() {
        let mut req: CreateSessionRequest = serde_json::from_value(serde_json::json!({
            "session_type": "spice",
            "hostname": "localhost",
            "port": 5900,
        }))
        .unwrap();
        req.fence_all_targets = true;
        let host = guacd_hostname_for(req, &["127.0.0.0/8"]).await;
        assert_eq!(host, "127.0.0.1");
    }

    /// A pinned RDP target cannot use Kerberos (the SPN comes from the name
    /// guacd dials), so the session is refused with a reason instead.
    #[tokio::test]
    async fn fenced_rdp_by_name_with_kerberos_is_refused() {
        let mgr = new_manager_for_tests();
        let mut req = rdp_request("localhost", true);
        req.auth_pkg = Some("kerberos".into());
        match mgr.create_session(req, "pu@example.com".into()).await {
            Err(SessionError::ValidationError(msg)) => {
                assert!(msg.contains("Kerberos"), "got: {msg}")
            }
            other => panic!(
                "expected Kerberos refusal, got {:?}",
                other.map(|i| i.session_id)
            ),
        }
    }

    /// audit 2027-01, P8: the SPICE proxy Proxmox names is handed to guacd as
    /// the checked address, and never as rustguac's own.
    #[tokio::test]
    async fn spice_proxy_is_pinned_to_the_checked_address() {
        let allowed = ["127.0.0.0/8".to_string()];
        assert_eq!(
            pinned_spice_proxy("http://localhost:3128", Some(&allowed))
                .await
                .unwrap(),
            "http://127.0.0.1:3128"
        );
        assert_eq!(
            pinned_spice_proxy("http://[::1]:3128", None).await.unwrap(),
            "http://[::1]:3128"
        );
        assert!(pinned_spice_proxy("http://192.0.2.1:3128", Some(&allowed))
            .await
            .is_err());
        assert!(pinned_spice_proxy("http://127.0.0.2:3128", None)
            .await
            .is_err());
        assert!(pinned_spice_proxy("http://127.0.0.2:3128", Some(&allowed))
            .await
            .is_err());
    }

    /// audit 2027-01, P7: `proxmox_url` is scheme://host[:port] only.
    #[test]
    fn proxmox_url_is_only_scheme_host_and_port() {
        let u = parse_pve_url("https://PVE.example.com:8006/").unwrap();
        assert_eq!(
            u,
            PveUrl {
                scheme: "https".into(),
                host: "pve.example.com".into(),
                port: 8006,
                tunnel_port: 8006,
            }
        );
        let u = parse_pve_url("https://[::1]").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.tunnel_port), ("::1", 443, 8006));
        for bad in [
            "http://pve:8006/latest/meta-data/?",
            "http://pve:8006/?x",
            "http://pve:8006/#f",
            "http://u:p@pve:8006",
            "ftp://pve",
            "pve:8006",
        ] {
            assert!(parse_pve_url(bad).is_err(), "{bad}");
        }
    }

    fn fenced_proxmox(url: &str) -> CreateSessionRequest {
        fenced_request(serde_json::json!({
            "session_type": "proxmox",
            "proxmox_url": url,
            "proxmox_vmid": 100,
        }))
    }

    async fn proxmox_error(mgr: &SessionManager, req: CreateSessionRequest) -> String {
        match mgr.create_session(req, "pu@example.com".into()).await {
            Err(SessionError::ValidationError(msg)) => msg,
            other => panic!("expected an error, got {:?}", other.map(|i| i.session_id)),
        }
    }

    /// audit 2027-01, P7: every address of the API host must be allowed
    /// (the check used to pass if any one was, and reqwest then resolved the
    /// name again). `localhost` is 127.0.0.1 (allowed) and ::1 (not) here.
    #[tokio::test]
    async fn fenced_proxmox_api_needs_every_address_allowed() {
        if !localhost_is_dual_stack().await {
            return;
        }
        let mgr = manager_with_guacd("127.0.0.1:9", &["127.0.0.0/8"]);
        let msg = proxmox_error(&mgr, fenced_proxmox("http://localhost:9")).await;
        assert!(msg.contains("allowed network list"), "got: {msg}");
    }

    /// audit 2027-01, P7: a redirect from an allowed address, a path aimed at
    /// another service, and an error body are all refused or kept back.
    #[tokio::test]
    async fn fenced_proxmox_api_cannot_reach_or_read_other_services() {
        use crate::pve::tests::{http_response, http_server};
        use std::sync::atomic::Ordering;
        let (secret, secret_hits) =
            http_server(http_response("403 Forbidden", "", "SECRET-METADATA-TOKEN")).await;
        let (redirector, redirector_hits) = http_server(http_response(
            "302 Found",
            &format!("Location: http://{secret}/latest/meta-data/\r\n"),
            "",
        ))
        .await;
        let mgr = new_manager_for_tests();

        let msg = proxmox_error(&mgr, fenced_proxmox(&format!("http://{redirector}"))).await;
        assert!(!msg.contains("SECRET"), "got: {msg}");
        assert_eq!(secret_hits.load(Ordering::SeqCst), 0, "redirect followed");

        let msg = proxmox_error(
            &mgr,
            fenced_proxmox(&format!("http://{redirector}/latest/meta-data/?")),
        )
        .await;
        assert!(msg.contains("proxmox_url"), "got: {msg}");
        assert_eq!(redirector_hits.load(Ordering::SeqCst), 1);

        let msg = proxmox_error(&mgr, fenced_proxmox(&format!("http://{secret}"))).await;
        assert!(msg.contains("403") && !msg.contains("SECRET"), "got: {msg}");
    }

    /// audit 2027-01, P9: `spice_proxy` and `kdc_url` name hosts guacd
    /// connects to that no allowlist fences, so an ad-hoc caller below admin
    /// may not set them.
    #[test]
    fn adhoc_policy_drops_spice_proxy_and_kdc_url() {
        let mut req: CreateSessionRequest = serde_json::from_value(serde_json::json!({
            "session_type": "spice",
            "hostname": "10.0.0.5",
            "spice_proxy": "http://127.0.0.2:3128",
            "kdc_url": "127.0.0.2:88",
        }))
        .unwrap();
        apply_adhoc_policy(&mut req, false, &crate::config::Config::default());
        assert!(req.spice_proxy.is_none() && req.kdc_url.is_none());
    }

    /// audit 2027-01, P9: even from an entry or an admin, a SPICE proxy or
    /// KDC may not be rustguac's own address, and an http proxy is handed to
    /// guacd as its checked address.
    #[tokio::test]
    async fn entry_spice_proxy_and_kdc_may_not_be_internal() {
        let (addr, rx) = fake_guacd(&["hostname", "port", "proxy"]).await;
        let mgr = manager_with_guacd(&addr, &["127.0.0.0/8"]);
        let spice = |proxy: &str| -> CreateSessionRequest {
            serde_json::from_value(serde_json::json!({
                "session_type": "spice",
                "hostname": "127.0.0.1",
                "port": 5900,
                "spice_proxy": proxy,
            }))
            .unwrap()
        };
        for proxy in [
            "http://127.0.0.2:3128",
            "127.0.0.2:3128",
            "http://[::ffff:127.0.0.2]:3128",
        ] {
            match mgr.create_session(spice(proxy), "admin".into()).await {
                Err(SessionError::ValidationError(msg)) => {
                    assert!(msg.contains("SPICE proxy"), "{proxy}: {msg}")
                }
                other => panic!(
                    "{proxy}: expected refusal, got {:?}",
                    other.map(|i| i.session_id)
                ),
            }
        }
        let _ = mgr
            .create_session(spice("http://localhost:3128"), "admin".into())
            .await;
        let args = tokio::time::timeout(std::time::Duration::from_secs(10), rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            args["proxy"] == "http://127.0.0.1:3128" || args["proxy"] == "http://[::1]:3128",
            "got {}",
            args["proxy"]
        );

        let mut rdp = rdp_request("127.0.0.1", false);
        rdp.kdc_url = Some("https://127.0.0.2/KdcProxy".into());
        match mgr.create_session(rdp, "admin".into()).await {
            Err(SessionError::ValidationError(msg)) => assert!(msg.contains("KDC"), "{msg}"),
            other => panic!(
                "expected KDC refusal, got {:?}",
                other.map(|i| i.session_id)
            ),
        }
    }

    /// audit 2027-01, P11: a Proxmox session verifies the API certificate
    /// unless `proxmox_verify_tls` is false, and says what to configure for
    /// a self-signed cluster.
    #[tokio::test]
    async fn proxmox_verifies_the_api_certificate_by_default() {
        use crate::pve::tests::{http_response, https_server, test_pki};
        let pki = test_pki("pve.test");
        let addr = https_server(&pki, http_response("403 Forbidden", "", "")).await;
        let mgr = new_manager_for_tests();
        let msg = proxmox_error(&mgr, fenced_proxmox(&format!("https://{addr}"))).await;
        assert!(msg.contains("tls_fingerprints"), "got: {msg}");

        let mut req = fenced_proxmox(&format!("https://{addr}"));
        req.proxmox_verify_tls = Some(false);
        let msg = proxmox_error(&mgr, req).await;
        assert!(msg.contains("403"), "got: {msg}");
    }

    #[tokio::test]
    async fn fenced_proxmox_api_outside_allowlist_refused() {
        let mgr = new_manager_for_tests();
        let req = fenced_request(serde_json::json!({
            "session_type": "proxmox",
            "proxmox_url": "https://192.0.2.20:8006",
            "proxmox_vmid": 100,
        }));
        match mgr.create_session(req, "pu@example.com".into()).await {
            Err(SessionError::ValidationError(msg)) => {
                assert!(msg.contains("Proxmox API"), "got: {msg}")
            }
            other => panic!(
                "expected Proxmox refusal, got {:?}",
                other.map(|i| i.session_id)
            ),
        }
    }

    /// Audit 2027-01, review of P18: allowed_domains values become
    /// host-mode `--host-rules` entries, so a session (ad hoc, or from an
    /// entry saved before the check) with one that is not a domain name is
    /// refused before any browser starts.
    #[tokio::test]
    async fn web_session_refuses_allowed_domains_that_are_not_domains() {
        let mgr = new_manager_for_tests();
        for bad in ["*", "127.0.0.?", "a.com, EXCLUDE *"] {
            let req = fenced_request(serde_json::json!({
                "session_type": "web",
                "url": "https://example.com/",
                "allowed_domains": ["example.com", bad],
            }));
            match mgr.create_session(req, "pu@example.com".into()).await {
                Err(SessionError::ValidationError(msg)) => {
                    assert!(msg.contains("allowed_domains"), "{bad}: {msg}")
                }
                other => panic!(
                    "{bad}: expected a refusal, got {:?}",
                    other.map(|i| i.session_id)
                ),
            }
        }
    }

    #[test]
    fn wol_is_dropped_for_untrusted_ad_hoc_and_wait_is_capped() {
        let req = fenced_request(serde_json::json!({
            "session_type": "ssh",
            "wol_send_packet": true,
            "wol_mac_addr": "00:11:22:33:44:55",
            "wol_broadcast_addr": "192.0.2.255",
            "wol_udp_port": 4822,
            "wol_wait_time": 999999,
        }));
        let fenced = wol_params(&req, true);
        assert!(!fenced.send_packet && fenced.broadcast_addr.is_none());
        let trusted = wol_params(&req, false);
        assert!(trusted.send_packet);
        assert_eq!(trusted.wait_time, Some(MAX_WOL_WAIT_SECS));
    }

    async fn allowed_address_for_test(host: &str) -> Result<std::net::IpAddr, SessionError> {
        allowed_address(host, 22, &["10.0.0.0/8".to_string()]).await
    }

    /// Reproduces the DNS stall: with a resolver that never answers, the
    /// allowlist lookup held tokio worker threads for the whole resolver
    /// timeout, so the rest of rustguac (including /api/health) stopped.
    /// Needs a dead resolver, so it is ignored by default. Run it with:
    ///
    ///   printf 'nameserver 10.255.255.1\noptions timeout:3 attempts:2\n' > /tmp/dead.conf
    ///   unshare -rm sh -c 'mount --bind /tmp/dead.conf /etc/resolv.conf && \
    ///     cargo test slow_dns_does_not_stall_the_runtime -- --ignored'
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs a resolver that does not answer; see the comment"]
    async fn slow_dns_does_not_stall_the_runtime() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let beats = Arc::new(AtomicU64::new(0));
        let b = beats.clone();
        let heartbeat = tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                b.fetch_add(1, Ordering::Relaxed);
            }
        });
        let lookups: Vec<_> = (0..4)
            .map(|i| {
                tokio::spawn(async move {
                    let host = format!("host{i}.unresolvable.example");
                    let _ = allowed_address_for_test(&host).await;
                })
            })
            .collect();
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let n = beats.load(Ordering::Relaxed);
        heartbeat.abort();
        for l in lookups {
            l.abort();
        }
        // 3s at one beat per 50ms is ~60; a stalled runtime manages almost none.
        assert!(
            n >= 30,
            "runtime stalled during DNS lookups: {n} heartbeats in 3s"
        );
    }

    #[tokio::test]
    async fn test_allowed_address_returns_literal() {
        let ip = allowed_address("10.1.2.3", 22, &["10.0.0.0/8".into()])
            .await
            .unwrap();
        assert_eq!(ip.to_string(), "10.1.2.3");
    }

    /// A dual-stack name with only one family allowed still resolves to the
    /// allowed address instead of failing.
    #[tokio::test]
    async fn test_allowed_address_skips_disallowed_family() {
        let ip = allowed_address("localhost", 22, &["127.0.0.0/8".into()])
            .await
            .unwrap();
        assert!(ip.is_ipv4() && ip.is_loopback(), "got {ip}");
    }

    #[tokio::test]
    async fn test_allowed_address_rejects_when_none_allowed() {
        assert!(allowed_address("localhost", 22, &["10.0.0.0/8".into()])
            .await
            .is_err());
    }

    #[test]
    fn test_dial_host_brackets_ipv6() {
        assert_eq!(dial_host("10.0.0.1".parse().unwrap()), "10.0.0.1");
        assert_eq!(dial_host("::1".parse().unwrap()), "[::1]");
    }

    fn hop(hostname: &str, port: u16) -> tunnel::JumpHost {
        tunnel::JumpHost {
            hostname: hostname.into(),
            port,
            username: "u".into(),
            password: None,
            private_key: None,
            host_key: None,
        }
    }

    #[tokio::test]
    async fn session_network_without_hops_checks_the_target() {
        let cidrs = vec!["127.0.0.0/8".into()];
        assert!(check_session_network("127.0.0.1", 3389, &cidrs, &[])
            .await
            .is_ok());
        assert!(check_session_network("8.8.8.8", 3389, &cidrs, &[])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn session_network_with_hops_skips_unresolvable_target() {
        // The whole point of a bastion: the target name resolves only there.
        let rdp = vec!["10.0.0.0/8".into()];
        let hops = vec![hop("127.0.0.1", 22)];
        assert!(
            check_session_network("liva-z-remote", 3389, &rdp, &hops)
                .await
                .is_ok(),
            "bastion-only target name must not be resolved locally"
        );
    }

    #[tokio::test]
    async fn rdp_gateway_checks_gateway_and_skips_target_resolution() {
        let cidrs = vec!["127.0.0.0/8".into()];
        let gateway = check_rdp_session_network(
            "target-resolved-only-by-gateway.invalid",
            3389,
            Some("127.0.0.1"),
            None,
            &cidrs,
            &[],
            true,
        )
        .await
        .unwrap();
        assert_eq!(gateway.gateway.as_deref(), Some("127.0.0.1"));
    }

    #[tokio::test]
    async fn rdp_gateway_rejects_gateway_outside_allowlist() {
        let cidrs = vec!["10.0.0.0/8".into()];
        let err = check_rdp_session_network(
            "target-resolved-only-by-gateway.invalid",
            3389,
            Some("192.0.2.1"),
            Some(443),
            &cidrs,
            &[],
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("RD Gateway"));
        assert!(err.to_string().contains("allowed network list"));
    }

    #[tokio::test]
    async fn rdp_gateway_preserves_hostname_for_unfenced_sessions() {
        let cidrs = vec!["127.0.0.0/8".into(), "::1/128".into()];
        let gateway = check_rdp_session_network(
            "target-resolved-only-by-gateway.invalid",
            3389,
            Some("localhost"),
            None,
            &cidrs,
            &[],
            false,
        )
        .await
        .unwrap();
        assert_eq!(gateway.gateway.as_deref(), Some("localhost"));

        let pinned_gateway = check_rdp_session_network(
            "target-resolved-only-by-gateway.invalid",
            3389,
            Some("localhost"),
            None,
            &cidrs,
            &[],
            true,
        )
        .await
        .unwrap()
        .gateway
        .unwrap();
        assert!(pinned_gateway.parse::<std::net::IpAddr>().is_ok());
    }

    /// Audit 2027-01, review of P8: an entry's gateway name that also
    /// resolves outside the allowlist is not handed to guacd, which would
    /// resolve it again and could take the other address; guacd gets the
    /// checked address, as for a target.
    #[tokio::test]
    async fn rdp_gateway_name_with_a_forbidden_address_is_pinned() {
        if !localhost_is_dual_stack().await {
            return;
        }
        let cidrs = vec!["127.0.0.0/8".into()];
        let gateway = check_rdp_session_network(
            "target-resolved-only-by-gateway.invalid",
            3389,
            Some("localhost"),
            None,
            &cidrs,
            &[],
            false,
        )
        .await
        .unwrap();
        assert_eq!(gateway.gateway.as_deref(), Some("127.0.0.1"));
    }

    #[tokio::test]
    async fn rdp_gateway_rejects_ssh_jump_hosts() {
        let cidrs = vec!["127.0.0.0/8".into()];
        let err = check_rdp_session_network(
            "target-resolved-only-by-gateway.invalid",
            3389,
            Some("127.0.0.1"),
            None,
            &cidrs,
            &[hop("127.0.0.1", 22)],
            false,
        )
        .await
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("cannot be combined with SSH jump hosts"));
    }

    /// Hop 0 is fenced only for untrusted callers, where the chain is built
    /// (see `fenced_jump_host_outside_allowlist_refused`); admins and
    /// connection entries name their own bastions.
    #[tokio::test]
    async fn session_network_leaves_hop_zero_to_the_fence() {
        let rdp = vec!["10.0.0.0/8".into()];
        let hops = vec![hop("192.0.2.10", 22), hop("unresolvable-second-hop", 22)];
        assert!(check_session_network("liva-z-remote", 3389, &rdp, &hops)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_check_allowed_network_localhost_resolves() {
        // "localhost" should resolve to 127.0.0.1 or ::1
        let cidrs = vec!["127.0.0.0/8".into(), "::1/128".into()];
        assert!(check_allowed_network("localhost", 80, &cidrs).await.is_ok());
    }

    #[test]
    fn test_parse_autofill_none() {
        assert!(parse_autofill_credentials(None, None, None).is_none());
    }

    #[test]
    fn test_parse_autofill_empty_string() {
        assert!(parse_autofill_credentials(Some(""), None, None).is_none());
    }

    #[test]
    fn test_parse_autofill_invalid_json() {
        assert!(parse_autofill_credentials(Some("not json"), None, None).is_none());
    }

    #[test]
    fn test_parse_autofill_empty_array() {
        assert!(parse_autofill_credentials(Some("[]"), None, None).is_none());
    }

    #[test]
    fn test_parse_autofill_basic() {
        let json = r#"[{"url":"https://example.com","username":"alice","password":"secret"}]"#;
        let creds = parse_autofill_credentials(Some(json), None, None).unwrap();
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].0, "https://example.com");
        assert_eq!(creds[0].1, "alice");
        assert_eq!(creds[0].2, "secret");
    }

    #[test]
    fn test_parse_autofill_placeholder_substitution() {
        let json = r#"[{"url":"https://ex.com","username":"$USERNAME","password":"$PASSWORD"}]"#;
        let creds = parse_autofill_credentials(Some(json), Some("bob"), Some("pass123")).unwrap();
        assert_eq!(creds[0].1, "bob");
        assert_eq!(creds[0].2, "pass123");
    }

    #[test]
    fn test_parse_autofill_placeholder_no_credentials() {
        // Placeholders with no username/password should substitute empty strings
        let json = r#"[{"url":"https://ex.com","username":"$USERNAME","password":"$PASSWORD"}]"#;
        let creds = parse_autofill_credentials(Some(json), None, None).unwrap();
        assert_eq!(creds[0].1, "");
        assert_eq!(creds[0].2, "");
    }

    #[test]
    fn test_parse_autofill_multiple_entries() {
        let json = r#"[
            {"url":"https://app.com","username":"$USERNAME","password":"$PASSWORD"},
            {"url":"https://idp.com","username":"$USERNAME","password":"$PASSWORD"}
        ]"#;
        let creds = parse_autofill_credentials(Some(json), Some("alice"), Some("secret")).unwrap();
        assert_eq!(creds.len(), 2);
        assert_eq!(creds[0].0, "https://app.com");
        assert_eq!(creds[1].0, "https://idp.com");
    }

    #[test]
    fn test_parse_autofill_missing_fields_skipped() {
        // Entries missing required fields are silently skipped
        let json =
            r#"[{"url":"https://ex.com"},{"url":"https://ok.com","username":"a","password":"b"}]"#;
        let creds = parse_autofill_credentials(Some(json), None, None).unwrap();
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].0, "https://ok.com");
    }

    #[test]
    fn drive_cleanup_settings_no_config_uses_legacy_defaults() {
        // No drive config = legacy "always wipe immediately" so existing
        // installs that never touched [drive] keep prior behaviour.
        assert_eq!(drive_cleanup_settings(&None), (true, 0));
    }

    #[test]
    fn drive_cleanup_settings_passes_through_config() {
        let cfg = DriveConfig {
            enabled: true,
            cleanup_on_close: false,
            retention_secs: 600,
            ..DriveConfig::default()
        };
        assert_eq!(drive_cleanup_settings(&Some(cfg)), (false, 600));
    }

    #[test]
    fn drive_cleanup_settings_default_drive_config() {
        // The default DriveConfig uses cleanup_on_close=true, retention=0.
        let cfg = DriveConfig::default();
        assert_eq!(drive_cleanup_settings(&Some(cfg)), (true, 0));
    }

    // ── Pending-session reuse (repeat Connect on an entry) ──

    fn entry_request(extra: serde_json::Value) -> CreateSessionRequest {
        let mut body = serde_json::json!({
            "session_type": "rdp",
            "hostname": "rdp.example.test",
            "port": 3389,
            "username": "alice",
            "password": "correct horse",
            "domain": "CORP",
            "address_book_entry": "shared/ops/rdp-1",
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(body).unwrap()
    }

    /// A Pending session as `create_session` leaves it for an entry connect:
    /// guacd connected (any stream will do here), owner not yet attached.
    fn pending_entry_session(req: &CreateSessionRequest, created_by: &str) -> Session {
        let (a, _b) = tokio::io::duplex(64);
        let mut s = seed_test_session(&format!("tok-{}", Uuid::new_v4()));
        s.status = SessionStatus::Pending;
        s.guacd_stream = Some(Box::new(a));
        s.created_by = created_by.into();
        s.address_book_entry = req.address_book_entry.clone();
        s.reuse_fingerprint = req.reuse_fingerprint();
        s
    }

    #[test]
    fn reuse_fingerprint_tracks_target_and_credentials() {
        let base = entry_request(serde_json::json!({}));
        let same = entry_request(serde_json::json!({}));
        assert_eq!(base.reuse_fingerprint(), same.reuse_fingerprint());
        assert_eq!(base.reuse_fingerprint().len(), 64);
        // Does not contain a secret in the clear.
        assert!(!base.reuse_fingerprint().contains("correct horse"));

        for (key, value) in [
            ("password", serde_json::json!("wrong horse")),
            ("username", serde_json::json!("bob")),
            ("domain", serde_json::json!("OTHER")),
            ("private_key", serde_json::json!("-----BEGIN KEY-----")),
            ("hostname", serde_json::json!("rdp2.example.test")),
            ("port", serde_json::json!(3390)),
            ("jump_password", serde_json::json!("hop")),
        ] {
            let other = entry_request(serde_json::json!({ key: value }));
            assert_ne!(
                base.reuse_fingerprint(),
                other.reuse_fingerprint(),
                "{key} must change the fingerprint"
            );
        }
        // Display params are not part of it: a second click from a resized
        // window still reuses the session.
        let resized = entry_request(serde_json::json!({ "width": 800, "height": 600 }));
        assert_eq!(base.reuse_fingerprint(), resized.reuse_fingerprint());
        // Absent and empty are different, and so is a shifted boundary.
        let empty_pw = entry_request(serde_json::json!({ "password": "" }));
        let no_pw = {
            let mut r = entry_request(serde_json::json!({}));
            r.password = None;
            r
        };
        assert_ne!(empty_pw.reuse_fingerprint(), no_pw.reuse_fingerprint());
        let ab_c = entry_request(serde_json::json!({ "username": "ab", "password": "c" }));
        let a_bc = entry_request(serde_json::json!({ "username": "a", "password": "bc" }));
        assert_ne!(ab_c.reuse_fingerprint(), a_bc.reuse_fingerprint());
    }

    #[test]
    fn reuse_fingerprint_covers_every_setting_but_display() {
        // Not just credentials: an entry whose admin has turned recording
        // on, changed the security mode or enabled the drive since the
        // first click must not hand back the session made without it.
        let base = entry_request(serde_json::json!({}));
        for (key, value) in [
            ("enable_recording", serde_json::json!(true)),
            ("record_typescript", serde_json::json!(true)),
            ("security", serde_json::json!("nla")),
            ("ignore_cert", serde_json::json!(true)),
            ("enable_drive", serde_json::json!(true)),
            ("disable_copy", serde_json::json!(true)),
            ("allow_sharing", serde_json::json!(true)),
            ("container_env", serde_json::json!({"A": "1"})),
            // Another protocol of the same entry is another session (#296).
            ("address_book_protocol", serde_json::json!("ssh-2222")),
        ] {
            let other = entry_request(serde_json::json!({ key: value }));
            assert_ne!(
                base.reuse_fingerprint(),
                other.reuse_fingerprint(),
                "{key} must change the fingerprint"
            );
        }
        let mut fenced = entry_request(serde_json::json!({}));
        fenced.fence_all_targets = true;
        assert_ne!(base.reuse_fingerprint(), fenced.reuse_fingerprint());

        // Display-only fields do not: a resized window, another pixel
        // density or banner still reuses the Pending session.
        let display = entry_request(serde_json::json!({
            "width": 1696, "height": 944, "dpi": 192, "banner": "elsewhere"
        }));
        assert_eq!(base.reuse_fingerprint(), display.reuse_fingerprint());

        // A map's insertion order does not matter.
        let ab = entry_request(serde_json::json!({ "container_env": {"A": "1", "B": "2"} }));
        let ba = entry_request(serde_json::json!({ "container_env": {"B": "2", "A": "1"} }));
        assert_eq!(ab.reuse_fingerprint(), ba.reuse_fingerprint());
    }

    #[tokio::test]
    async fn changed_entry_settings_get_a_new_session() {
        let mgr = new_manager_for_tests();
        let req = entry_request(serde_json::json!({}));
        let id = insert_session(&mgr, pending_entry_session(&req, "alice@example.com")).await;

        for change in [
            serde_json::json!({ "enable_recording": true }),
            serde_json::json!({ "security": "nla" }),
            serde_json::json!({ "ignore_cert": true }),
            serde_json::json!({ "enable_drive": true }),
        ] {
            let next = entry_request(change.clone());
            assert!(
                mgr.find_reusable_session(
                    "alice@example.com",
                    "shared/ops/rdp-1",
                    &next.reuse_fingerprint(),
                )
                .await
                .is_none(),
                "{change} must not reuse the earlier session"
            );
        }
        let resized = entry_request(serde_json::json!({ "width": 800, "height": 600, "dpi": 144 }));
        let found = mgr
            .find_reusable_session(
                "alice@example.com",
                "shared/ops/rdp-1",
                &resized.reuse_fingerprint(),
            )
            .await
            .expect("only the display changed: reused");
        assert_eq!(found.session_id, id);
    }

    #[tokio::test]
    async fn fresh_pending_session_reused_for_same_entry_and_credentials() {
        let mgr = new_manager_for_tests();
        let req = entry_request(serde_json::json!({}));
        let id = insert_session(&mgr, pending_entry_session(&req, "alice@example.com")).await;

        let again = entry_request(serde_json::json!({}));
        let found = mgr
            .find_reusable_session(
                "alice@example.com",
                "shared/ops/rdp-1",
                &again.reuse_fingerprint(),
            )
            .await
            .expect("same entry, same credentials, within the window: reused");
        assert_eq!(found.session_id, id);
    }

    #[tokio::test]
    async fn retry_with_different_credentials_gets_a_new_session() {
        let mgr = new_manager_for_tests();
        let req = entry_request(serde_json::json!({}));
        insert_session(&mgr, pending_entry_session(&req, "alice@example.com")).await;

        // A mistyped password at the prompt, retried within 15 s: the old
        // Pending session holds the old password, so it must not be handed
        // back.
        let retry = entry_request(serde_json::json!({ "password": "wrong horse" }));
        assert!(mgr
            .find_reusable_session(
                "alice@example.com",
                "shared/ops/rdp-1",
                &retry.reuse_fingerprint(),
            )
            .await
            .is_none());
        let other_user = entry_request(serde_json::json!({ "username": "bob" }));
        assert!(mgr
            .find_reusable_session(
                "alice@example.com",
                "shared/ops/rdp-1",
                &other_user.reuse_fingerprint(),
            )
            .await
            .is_none());
    }

    #[tokio::test]
    async fn reuse_is_scoped_to_user_entry_status_and_age() {
        let mgr = new_manager_for_tests();
        let req = entry_request(serde_json::json!({}));
        let fp = req.reuse_fingerprint();

        insert_session(&mgr, pending_entry_session(&req, "alice@example.com")).await;
        // Another user's identical Pending session is not ours to take.
        assert!(mgr
            .find_reusable_session("mallory@example.com", "shared/ops/rdp-1", &fp)
            .await
            .is_none());
        // Nor is the same user's session for a different entry.
        assert!(mgr
            .find_reusable_session("alice@example.com", "shared/ops/rdp-2", &fp)
            .await
            .is_none());

        // An owner already attached: the stream is consumed, not re-ownable.
        let mgr = new_manager_for_tests();
        let mut active = pending_entry_session(&req, "alice@example.com");
        active.status = SessionStatus::Active;
        insert_session(&mgr, active).await;
        assert!(mgr
            .find_reusable_session("alice@example.com", "shared/ops/rdp-1", &fp)
            .await
            .is_none());

        // Older than the window: left to the pending-timeout reaper.
        let mgr = new_manager_for_tests();
        let mut stale = pending_entry_session(&req, "alice@example.com");
        stale.created_at =
            Utc::now() - chrono::Duration::seconds(SessionManager::REUSABLE_PENDING_SECS + 1);
        insert_session(&mgr, stale).await;
        assert!(mgr
            .find_reusable_session("alice@example.com", "shared/ops/rdp-1", &fp)
            .await
            .is_none());

        // No guacd stream (deferred connect): nothing to hand over yet.
        let mgr = new_manager_for_tests();
        let mut deferred = pending_entry_session(&req, "alice@example.com");
        deferred.guacd_stream = None;
        insert_session(&mgr, deferred).await;
        assert!(mgr
            .find_reusable_session("alice@example.com", "shared/ops/rdp-1", &fp)
            .await
            .is_none());
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::GuacdConnection(msg) => write!(f, "guacd connection failed: {}", msg),
            SessionError::NotFound => write!(f, "session not found"),
            SessionError::NotActive => write!(f, "session is not active"),
            SessionError::ValidationError(msg) => write!(f, "validation error: {}", msg),
            SessionError::BrowserSpawn(msg) => write!(f, "browser spawn failed: {}", msg),
            SessionError::VdiError(msg) => write!(f, "VDI error: {}", msg),
            SessionError::ShuttingDown => write!(f, "rustguac is shutting down"),
        }
    }
}
